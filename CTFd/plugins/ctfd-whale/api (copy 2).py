from datetime import datetime
import re  # 用于解析FRP规则中的端口
import os  # 用于读取文件
from flask import request
from flask_restx import Namespace, Resource, abort
from werkzeug.exceptions import Forbidden, NotFound

from CTFd.utils import user as current_user
from CTFd.utils import get_config, set_config
from CTFd.utils.decorators import admins_only, authed_only  # 确保导入正确
from .decorators import challenge_visible, frequency_limited
from .utils.control import ControlUtil
from .utils.db import DBContainer

admin_namespace = Namespace("ctfd-whale-admin")
user_namespace = Namespace("ctfd-whale-user")


@admin_namespace.errorhandler
@user_namespace.errorhandler
def handle_default(err):
    return {
        'success': False,
        'message': 'Unexpected things happened'
    }, 500


@admin_namespace.route('/container')
class AdminContainers(Resource):
    @staticmethod
    @admins_only
    def get():
        page = abs(request.args.get("page", 1, type=int))
        results_per_page = abs(request.args.get("per_page", 20, type=int))
        page_start = results_per_page * (page - 1)
        page_end = results_per_page * (page - 1) + results_per_page

        count = DBContainer.get_all_alive_container_count()
        containers = DBContainer.get_all_alive_container_page(
            page_start, page_end)

        return {'success': True, 'data': {
            'containers': containers,
            'total': count,
            'pages': int(count / results_per_page) + (count % results_per_page > 0),
            'page_start': page_start,
        }}

    @staticmethod
    @admins_only
    def patch():
        user_id = request.args.get('user_id', -1)
        result, message = ControlUtil.try_renew_container(user_id=int(user_id))
        if not result:
            abort(403, message, success=False)
        return {'success': True, 'message': message}

    @staticmethod
    @admins_only
    def delete():
        user_id = request.args.get('user_id')
        result, message = ControlUtil.try_remove_container(user_id)
        return {'success': result, 'message': message}


@user_namespace.route("/container")
class UserContainers(Resource):
    @staticmethod
    @authed_only  # 修复笔误：auted_only → authed_only
    @challenge_visible
    def get():
        user_id = current_user.get_current_user().id
        challenge_id = request.args.get('challenge_id')
        container = DBContainer.get_current_containers(user_id=user_id)
        if not container:
            return {'success': True, 'data': {}}
        timeout = int(get_config("whale:docker_timeout", "3600"))
        if int(container.challenge_id) != int(challenge_id):
            return abort(403, f'Container started but not from this challenge ({container.challenge.name})', success=False)
        
        # ========== 核心：读取local_port（你要的容器内网端口） ==========
        real_port = 9125  # 兜底默认端口
        # 你的 frpc.ini 实际路径
        frpc_ini_path = "/root/Desktop/CTFd/conf/frp/frpc.ini"
        
        if os.path.exists(frpc_ini_path):
            with open(frpc_ini_path, "r", encoding="utf-8") as f:
                frpc_content = f.read()
                # 匹配当前用户实例的规则
                rule_name = f"whale-{user_id}-{container.uuid}"
                # 正则匹配 local_port（替换成你需要的端口类型）
                rule_pattern = re.compile(r'\[{}\]\s*(?:.*\s)*?local_port\s*=\s*(\d+)'.format(re.escape(rule_name)))
                port_match = rule_pattern.search(frpc_content)
                if port_match:
                    real_port = int(port_match.group(1))  # 读取local_port
        
        # 生成访问地址（用local_port）
        direct_ip = get_config('whale:direct_ip_address', '192.168.109.130')
        correct_user_access = f"http://{direct_ip}:{real_port}"
        
        return {
            'success': True,
            'data': {
                'lan_domain': str(user_id) + "-" + container.uuid,
                'user_access': correct_user_access,
                'remaining_time': timeout - (datetime.now() - container.start_time).seconds,
                'port': real_port
            }
        }

    @staticmethod
    @authed_only  # 修复笔误：auted_only → authed_only
    @challenge_visible
    @frequency_limited
    def post():
        user_id = current_user.get_current_user().id
        ControlUtil.try_remove_container(user_id)

        current_count = DBContainer.get_all_alive_container_count()
        if int(get_config("whale:docker_max_container_count")) <= int(current_count):
            abort(403, 'Max container count exceed.', success=False)

        challenge_id = request.args.get('challenge_id')
        result, message = ControlUtil.try_add_container(
            user_id=user_id,
            challenge_id=challenge_id
        )
        if not result:
            abort(403, message, success=False)
        return {'success': True, 'message': message}

    @staticmethod
    @authed_only  # 修复笔误：auted_only → authed_only
    @challenge_visible
    @frequency_limited
    def patch():
        user_id = current_user.get_current_user().id
        challenge_id = request.args.get('challenge_id')
        docker_max_renew_count = int(get_config("whale:docker_max_renew_count", 5))
        container = DBContainer.get_current_containers(user_id)
        if container is None:
            abort(403, 'Instance not found.', success=False)
        if int(container.challenge_id) != int(challenge_id):
            abort(403, f'Container started but not from this challenge（{container.challenge.name}）', success=False)
        if container.renew_count >= docker_max_renew_count:
            abort(403, 'Max renewal count exceed.', success=False)
        result, message = ControlUtil.try_renew_container(user_id=user_id)
        return {'success': result, 'message': message}

    @staticmethod
    @authed_only  # 修复笔误：auted_only → authed_only
    @frequency_limited
    def delete():
        user_id = current_user.get_current_user().id
        result, message = ControlUtil.try_remove_container(user_id)
        if not result:
            abort(403, message, success=False)
        return {'success': True, 'message': message}
