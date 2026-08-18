"""客户数据库模块 — 演示 SQL 注入"""
import sqlite3

def get_customer(customer_id):
    conn = sqlite3.connect("customers.db")
    cur = conn.cursor()
    query = "SELECT * FROM customers WHERE id=" + str(customer_id)
    cur.execute(query)
    return cur.fetchone()
