# ps5-blu-point-cn — Docker image
#
# 仅适合 Linux 主机（NAS / 软路由 / x86 / ARM64）：
#   必须使用 --network host（share 宿主机的 LAN 接口），
#   并具备 NET_RAW + NET_ADMIN 能力（发送原始 ICMPv6 RA、绑定 UDP 546/547）。
#
# 构建：
#   docker build -t ps5-blu-point-cn:2.0.0 .
# 运行（交互）：
#   docker run --rm -it --network host --cap-add NET_RAW --cap-add NET_ADMIN \
#       -v "$PWD/docker-data:/data" ps5-blu-point-cn:2.0.0

# 默认官方源；国内网络可传 --build-arg BASE_IMAGE=<镜像加速地址>/library/python:3.12-slim-bookworm
ARG BASE_IMAGE=python:3.12-slim-bookworm
FROM ${BASE_IMAGE}

ARG APP_VERSION=2.0.0
LABEL org.opencontainers.image.title="ps5-blu-point-cn" \
      org.opencontainers.image.description="PS5 DHCPv6 pre-auth RCE jailbreak (CN, pure upstream engine)" \
      org.opencontainers.image.version="${APP_VERSION}" \
      org.opencontainers.image.authors="品技论坛-songwufan"

# HOME=/data：程序把记住的固件/网卡/目标 IP 与热更新缓存都放在这里，便于挂载持久化
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    TZ=Asia/Shanghai \
    HOME=/data

# 运行所需的系统工具（纯标准库，无 pip 依赖）：
#   iproute2     -> ip 命令（网卡枚举 / 邻居表 / 默认路由）
#   iputils-ping -> ping（PS5 在线探测）
#   ca-certificates / tzdata -> 热更新 HTTPS 与本地时区
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      iproute2 \
      iputils-ping \
      ca-certificates \
      tzdata \
 && ln -snf /usr/share/zoneinfo/$TZ /etc/localtime \
 && echo $TZ > /etc/timezone \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY . /app

# 构建期自检：核心模块可导入、内置热补丁数据完整
RUN mkdir -p /data \
 && python3 -c "import ps5jail, exploit, poc, vuln_test, netenv, auto_load, hotupdate, verify, hot_builtins, chains.relapse, chains.relapse_offsets, chains.relapse_stages"

VOLUME ["/data"]
# 说明性声明；实际通信在 host 网络命名空间中完成
EXPOSE 546/udp 547/udp

ENTRYPOINT ["python3", "/app/ps5jail.py"]
