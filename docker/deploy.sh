#!/bin/bash

set -e

echo "🐬 Apache DolphinScheduler 3.4.0 + SeaTunnel 2.3.12 部署脚本 (ARM64优化)"
echo "=============================================================="

# 创建必要目录
mkdir -p logs/{master,worker,api,alert,seatunnel}
mkdir -p data/{postgresql,zookeeper,master,worker,api}
mkdir -p seatunnel-jobs seatunnel-connectors

# 设置权限
chmod -R 777 logs data seatunnel-jobs seatunnel-connectors 2>/dev/null || true

echo "📦 步骤1: 检查Docker Buildx..."
# 确保启用 buildx 支持多平台
docker buildx create --use --name multiarch-builder 2>/dev/null || docker buildx use multiarch-builder || true

echo "📦 步骤2: 构建自定义镜像..."
# 使用 --load 参数加载到本地镜像库
docker-compose build --no-cache dolphinscheduler-worker seatunnel-server

echo "🚀 步骤3: 启动基础服务..."
docker-compose up -d dolphinscheduler-postgresql dolphinscheduler-zookeeper

echo "⏳ 步骤4: 等待数据库初始化 (约20秒)..."
sleep 20

echo "🚀 步骤5: 启动DolphinScheduler核心服务..."
docker-compose up -d dolphinscheduler-master dolphinscheduler-api dolphinscheduler-alert

echo "🚀 步骤6: 启动SeaTunnel服务..."
docker-compose up -d seatunnel-server

echo "⏳ 步骤7: 等待服务就绪 (约30秒)..."
sleep 30

echo ""
echo "✅ 部署完成!"
echo "=============================================================="
echo "🌐 DolphinScheduler Web UI: http://localhost:12345"
echo "   默认账号: admin / dolphinscheduler123"
echo ""
echo "🔌 服务端口映射:"
echo "   - API Server:    http://localhost:12345"
echo "   - Master:        localhost:5678"
echo "   - Worker:        localhost:1234"
echo "   - SeaTunnel:     localhost:5801"
echo ""
echo "📋 查看服务状态:"
echo "   docker-compose ps"
echo ""
echo "📜 查看实时日志:"
echo "   docker-compose logs -f --tail=100"
echo ""
echo "🛑 停止服务:"
echo "   docker-compose down -v"
echo "=============================================================="