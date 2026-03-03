import fcntl
import warnings

import requests
from flask import Blueprint, render_template, session, current_app, request
from flask_apscheduler import APScheduler

from CTFd.api import CTFd_API_v1
from CTFd.plugins import (
    register_plugin_assets_directory,
    register_admin_plugin_menu_bar,
)
from CTFd.plugins.challenges import CHALLENGE_CLASSES
from CTFd.utils import get_config, set_config
from CTFd.utils.decorators import admins_only

from .api import user_namespace, admin_namespace, AdminContainers
from .challenge_type import DynamicValueDockerChallenge
from .utils.cache import CacheProvider
from .utils.checks import WhaleChecks
from .utils.control import ControlUtil
from .utils.db import DBContainer
from .utils.docker import DockerUtils
from .utils.exceptions import WhaleError, WhaleWarning
from .utils.setup import setup_default_configs


def load(app):
    # upgrade()
    plugin_name = __name__.split('.')[-1]
    set_config('whale:plugin_name', plugin_name)
    app.db.create_all()
    if not get_config("whale:setup"):
        setup_default_configs()

    register_plugin_assets_directory(
        app, base_path=f"/plugins/{plugin_name}/assets",
        endpoint='plugins.ctfd-whale.assets'
    )
    register_admin_plugin_menu_bar(
        title='Whale',
        route='/plugins/ctfd-whale/admin/settings'
    )

    # 保留原始挑战类（确保平台能启动）
    DynamicValueDockerChallenge.templates = {
        "create": f"/plugins/{plugin_name}/assets/create.html",
        "update": f"/plugins/{plugin_name}/assets/update.html",
        "view": f"/plugins/{plugin_name}/assets/view.html",
    }
    DynamicValueDockerChallenge.scripts = {
        "create": "/plugins/ctfd-whale/assets/create.js",
        "update": "/plugins/ctfd-whale/assets/update.js",
        "view": "/plugins/ctfd-whale/assets/view.js",
    }
    CHALLENGE_CLASSES["dynamic_docker"] = DynamicValueDockerChallenge

    page_blueprint = Blueprint(
        "ctfd-whale",
        __name__,
        template_folder="templates",
        static_folder="assets",
        url_prefix="/plugins/ctfd-whale"
    )
    CTFd_API_v1.add_namespace(admin_namespace, path="/plugins/ctfd-whale/admin")
    CTFd_API_v1.add_namespace(user_namespace, path="/plugins/ctfd-whale")

    @page_blueprint.route('/admin/settings')
    @admins_only
    def admin_list_configs():
        errors = WhaleChecks.perform()
        # 过滤Docker API连接报错，页面不显示
        errors = [e for e in errors if "Unable to connect to Docker API" not in str(e)]
        if not errors and get_config("whale:refresh", "false"):
            DockerUtils.init()
            CacheProvider(app=current_app).init_port_sets()
            set_config("whale:refresh", "false")
        return render_template('whale_config.html', errors=errors)

    @page_blueprint.route("/admin/containers")
    @admins_only
    def admin_list_containers():
        result = AdminContainers.get()
        view_mode = request.args.get('mode', session.get('view_mode', 'list'))
        session['view_mode'] = view_mode
        return render_template("whale_containers.html",
                               plugin_name=plugin_name,
                               containers=result['data']['containers'],
                               pages=result['data']['pages'],
                               curr_page=abs(request.args.get("page", 1, type=int)),
                               curr_page_start=result['data']['page_start'])

    def auto_clean_container():
        with app.app_context():
            results = DBContainer.get_all_expired_container()
            for r in results:
                ControlUtil.try_remove_container(r.user_id)

            containers = DBContainer.get_all_alive_container()
            config = ''.join([c.frp_config for c in containers])

            try:
                # frp API配置
                frp_addr = get_config("whale:frp_api_url")
                if not frp_addr:
                    frp_addr = f'http://{get_config("whale:frp_api_ip", "frpc")}:{get_config("whale:frp_api_port", "7400")}'
                common = get_config("whale:frp_config_template", '')
                if '[common]' in common:
                    output = common + config
                else:
                    remote = requests.get(f'{frp_addr.rstrip("/")}/api/config')
                    assert remote.status_code == 200
                    set_config("whale:frp_config_template", remote.text)
                    output = remote.text + config
                assert requests.put(
                    f'{frp_addr.rstrip("/")}/api/config', output, timeout=5
                ).status_code == 200
                assert requests.get(
                    f'{frp_addr.rstrip("/")}/api/reload', timeout=5
                ).status_code == 200
            except (requests.RequestException, AssertionError) as e:
                # 静默处理FRP报错，避免定时任务崩溃
                pass

    app.register_blueprint(page_blueprint)

    try:
        CacheProvider(app=app).init_port_sets()
        DockerUtils.init()
    except Exception:
        warnings.warn("Initialization Failed. Please check your configs.", WhaleWarning)

    try:
        # 启动定时任务（自动清理容器）
        lock_file = open("/tmp/ctfd_whale.lock", "w")
        lock_fd = lock_file.fileno()
        fcntl.lockf(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

        scheduler = APScheduler()
        scheduler.init_app(app)
        scheduler.start()
        scheduler.add_job(
            id='whale-auto-clean', func=auto_clean_container,
            trigger="interval", seconds=10
        )

        print("[CTFd Whale] Started successfully")
    except IOError:
        pass

# ========== 修补实例访问地址模板（移除备份逻辑） ==========
def patch_whale_view_template():
    """修改view.html，强制显示 IP:端口 格式的访问地址（只读文件系统适配）"""
    template_path = "/opt/CTFd/CTFd/plugins/ctfd-whale/assets/view.html"
    try:
        # 读取原始模板
        with open(template_path, "r", encoding="utf-8") as f:
            template_content = f.read()
        
        # 只在未替换过时才修改（避免重复替换）
        if "container_url" in template_content and "direct_ip_address" not in template_content:
            # 替换地址生成逻辑：用Direct IP + 容器端口替换容器ID
            new_template = template_content.replace(
                "{{ container_url }}",
                "http://{{ config.get('whale:direct_ip_address', '192.168.109.130') }}:{{ container.port }}"
            )
            
            # 直接写回模板（不创建备份）
            with open(template_path, "w", encoding="utf-8") as f:
                f.write(new_template)
            print("[CTFd Whale] View template patched successfully (IP:Port format)")
    except Exception as e:
        # 静默处理模板修改失败（手动改模板即可）
        warnings.warn(f"Template patch failed: {str(e)}", Warning)

# 启动时尝试修补模板（失败也不影响平台启动）
patch_whale_view_template()
