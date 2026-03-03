import json
import random
import uuid
import warnings
import subprocess
import os
from collections import OrderedDict

import docker
from flask import current_app

from CTFd.utils import get_config, set_config
from CTFd.models import db
from .exceptions import WhaleError  # 修复：从当前目录导入exceptions
from ..models import WhaleContainer  # 保留容器模型导入


def get_docker_client():
    """修复API版本兼容问题，强制指定高版本"""
    try:
        client = docker.DockerClient(
            base_url=get_config("whale:docker_api_url", "unix:///var/run/docker.sock"),
            version="1.44"
        )
        client.ping()  # 测试连接
        return client
    except Exception as e:
        # 兜底：自动协商版本
        client = docker.DockerClient(
            base_url=get_config("whale:docker_api_url", "unix:///var/run/docker.sock")
        )
        return client


class DockerUtils:
    client = None

    @staticmethod
    def init():
        """初始化Docker客户端"""
        try:
            DockerUtils.client = get_docker_client()
        except Exception as e:
            # 初始化失败时创建兜底客户端
            DockerUtils.client = docker.DockerClient(
                base_url="unix:///var/run/docker.sock",
                version="1.44"
            )
            warnings.warn(f"Docker Connection Error: {str(e)}", Warning)

    @staticmethod
    def add_container(container):
        """适配单机模式：创建普通容器 + 自动配置FRP TCP端口映射"""
        if not DockerUtils.client:
            DockerUtils.init()
        
        return DockerUtils._create_standalone_container_single(container)

    @staticmethod
    def _create_standalone_container_single(container):
        """单机模式容器创建逻辑 + 自动FRP TCP端口配置"""
        try:
            # 1. 容器名称规则（和销毁逻辑保持一致）
            container_name = f'whale-{container.user_id}-{container.uuid}'
            
            # 2. 先删除同名旧容器（避免冲突）
            try:
                old_c = DockerUtils.client.containers.get(container_name)
                old_c.stop(timeout=5)
                old_c.remove(force=True)
            except docker.errors.NotFound:
                pass
            
            # 3. 端口映射：随机宿主机端口映射到容器80端口
            ports = {
                "80/tcp": None  # None表示随机分配宿主机端口
            }
            
            # 4. 环境变量：注入FLAG
            environment = {
                "FLAG": container.flag
            }
            
            # 5. 资源限制
            mem_limit = DockerUtils.convert_readable_text(container.challenge.memory_limit)
            cpu_limit = container.challenge.cpu_limit
            
            # 6. 创建容器（单机模式核心）
            c = DockerUtils.client.containers.run(
                image=container.challenge.docker_image,
                name=container_name,
                ports=ports,
                environment=environment,
                mem_limit=mem_limit if mem_limit > 0 else "512m",
                cpu_period=100000,
                cpu_quota=int(cpu_limit * 100000) if cpu_limit > 0 else 50000,
                detach=True,
                restart_policy={"Name": "no"},
                network="bridge",
                labels={"whale_id": f"{container.user_id}-{container.uuid}"}  # 标签供销毁
            )
            
            # 7. 刷新容器信息，获取宿主机映射端口
            c.reload()
            host_port = c.attrs['NetworkSettings']['Ports']['80/tcp'][0]['HostPort']
            
            # 8. 自动分配FRP remote_port（9125开始，避免冲突）
            # 读取已用端口，分配下一个可用端口
            used_ports = []
            frpc_ini_path = "/ctfd_frp_config/frpc.ini"
            if os.path.exists(frpc_ini_path):
                with open(frpc_ini_path, "r", encoding="utf-8") as f:
                    for line in f.readlines():
                        if "remote_port = " in line:
                            used_ports.append(int(line.strip().split("=")[1].strip()))
            
            # 从9125开始找第一个未使用的端口
            remote_port = 9125
            while remote_port in used_ports:
                remote_port += 1
                if remote_port > 9129:  # 端口上限，避免溢出
                    remote_port = 9125
            
            # 9. 自动配置FRP TCP端口映射
            DockerUtils._add_frp_proxy(container, host_port, remote_port)
            
            # 10. 更新容器FRP端口配置（页面显示用）
            container.port = remote_port
            db.session.commit()  # 关键：提交到数据库
            
            return True
        except Exception as e:
            raise WhaleError(f"Create Container Error: {str(e)}")

    @staticmethod
    def _add_frp_proxy(container, host_port, remote_port):
        """适配Whale：TCP端口转发规则（用户直接访问IP:端口）"""
        try:
            # 1. 容器内FRPC配置文件路径（挂载后的路径）
            frpc_ini_path = "/ctfd_frp_config/frpc.ini"
            # 规则名称
            proxy_name = f"whale-{container.user_id}-{container.uuid}"
            
            # 2. 先删除旧的同名规则（避免重复）
            DockerUtils._remove_frp_proxy(container)
            
            # 3. 构建TCP端口FRP规则（核心修改）
            frp_rule = f"""
[{proxy_name}]
type = tcp
local_ip = 172.1.0.1  # frp_connect网络网关，必改！
local_port = {host_port}
remote_port = {remote_port}

"""
            # 4. 写入FRPC配置文件
            if os.path.exists(frpc_ini_path):
                with open(frpc_ini_path, "a", encoding="utf-8") as f:
                    f.write(frp_rule)
                warnings.warn(f"✅ FRP TCP规则已写入: {frpc_ini_path} (远程端口: {remote_port})", Warning)
            else:
                warnings.warn(f"❌ 容器内未找到FRPC配置文件: {frpc_ini_path}", Warning)
                return
            
            # 5. 重启FRPC容器使规则生效
            result = subprocess.run(
                ["docker-compose", "-f", "/root/Desktop/CTFd/docker-compose.yml", "restart", "frpc"],
                timeout=30,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )
            if result.returncode == 0:
                warnings.warn(f"✅ FRPC容器重启成功，TCP端口规则已生效", Warning)
            else:
                warnings.warn(f"❌ FRPC重启失败: {result.stderr.decode('utf-8')}", Warning)
            
        except Exception as e:
            warnings.warn(f"❌ 添加FRP TCP规则失败: {str(e)}", Warning)

    @staticmethod
    def remove_container(container):
        """单机模式容器销毁逻辑 + 自动删除FRP映射"""
        if not DockerUtils.client:
            DockerUtils.init()
        
        try:
            # 1. 先删除FRP转发规则
            DockerUtils._remove_frp_proxy(container)
            
            # 2. 容器名称/标签规则
            whale_id = f'whale-{container.user_id}-{container.uuid}'
            label_whale_id = f'{container.user_id}-{container.uuid}'
            
            # 3. 尝试通过名称查找并删除容器
            try:
                c = DockerUtils.client.containers.get(whale_id)
                c.stop(timeout=5)  # 强制停止容器（5秒超时）
                c.remove(force=True)  # 强制删除容器
                return True
            except docker.errors.NotFound:
                # 4. 名称找不到时，按标签查找
                for c in DockerUtils.client.containers.list(all=True):
                    if c.labels.get("whale_id") == label_whale_id:
                        c.stop(timeout=5)
                        c.remove(force=True)
                        return True
            except Exception as e:
                warnings.warn(f"⚠️ 删除容器警告: {str(e)}", Warning)
        except Exception as e:
            pass
        return False

    @staticmethod
    def _remove_frp_proxy(container):
        """删除TCP端口FRP规则"""
        try:
            # 1. 容器内FRPC配置文件路径
            frpc_ini_path = "/ctfd_frp_config/frpc.ini"
            proxy_name = f"whale-{container.user_id}-{container.uuid}"
            
            # 2. 检查配置文件是否存在
            if not os.path.exists(frpc_ini_path):
                warnings.warn(f"❌ 容器内未找到FRPC配置文件: {frpc_ini_path}", Warning)
                return
            
            # 3. 读取配置文件并过滤掉目标规则
            with open(frpc_ini_path, "r", encoding="utf-8") as f:
                lines = f.readlines()
            
            new_lines = []
            skip_line = False
            for line in lines:
                # 匹配规则开头，开始跳过
                if line.strip() == f"[{proxy_name}]":
                    skip_line = True
                    continue
                # 遇到新的规则开头或空行，停止跳过
                if skip_line and (line.strip().startswith("[") or line.strip() == ""):
                    skip_line = False
                # 非跳过行保留
                if not skip_line:
                    new_lines.append(line)
            
            # 4. 写回过滤后的配置文件
            with open(frpc_ini_path, "w", encoding="utf-8") as f:
                f.writelines(new_lines)
            
            # 5. 重启FRPC容器使规则生效
            result = subprocess.run(
                ["docker-compose", "-f", "/root/Desktop/CTFd/docker-compose.yml", "restart", "frpc"],
                timeout=30,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )
            if result.returncode == 0:
                warnings.warn(f"✅ FRP规则已删除: {proxy_name}，FRPC重启成功", Warning)
            else:
                warnings.warn(f"❌ FRPC重启失败: {result.stderr.decode('utf-8')}", Warning)
            
        except Exception as e:
            warnings.warn(f"❌ 删除FRP规则失败: {str(e)}", Warning)

    @staticmethod
    def convert_readable_text(text):
        """保留原有转换逻辑"""
        if not text:
            return 0
        lower_text = text.lower()
        if lower_text.endswith("k"):
            return int(text[:-1]) * 1024
        if lower_text.endswith("m"):
            return int(text[:-1]) * 1024 * 1024
        if lower_text.endswith("g"):
            return int(text[:-1]) * 1024 * 1024 * 1024
        return int(text) if text.isdigit() else 0

    @staticmethod
    def choose_node(image, nodes):
        """单机模式下无需选择节点，返回空"""
        return ""
