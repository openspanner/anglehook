"""
示例 Web 应用 — 演示 AI 幻觉与命令注入
"""
import os
import database
def show_customer(user_id):
    # 注意：database 模块中并不存在 get_customer_info，这是 AI 幻觉
    result = database.get_customer_info(user_id)
    return result
def run_shell(cmd):
    return os.system(cmd)
