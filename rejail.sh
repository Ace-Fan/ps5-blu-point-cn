#!/bin/bash
# rejail.sh —— PS5（11.60）越狱辅助：前台常驻，PS5 每次重启后自动重新越狱
#
# 默认前台常驻监听：保持终端开着即可。PS5 每次开机/重启（9021 关闭并重新上线）
# 会自动重新监听并越狱，不用重跑脚本；成功后待命。Ctrl-C 退出并停止监听。
# 若启动时 PS5 已是越狱状态（9021 开放），则不重复越狱、也不重复自动加载，直接待命。
# 固件版本：未传 --firmware 时启动会列出支持的版本并提示输入（回车用上次/默认 11.60），
#           选择会记住在项目目录 .rejail_firmware；非交互环境自动用上次/默认值。
#
# 用法：
#   ./rejail.sh                # 前台常驻（默认）：保持终端开着即可。
#                              #   启动监听→PS5 触发后越狱→成功后待命；
#                              #   PS5 断电重启后（9021 关闭并重新上线）自动重新监听并越狱
#   ./rejail.sh --once         # 只跑一轮：监听→等待触发→验证→退出
#   ./rejail.sh --verify       # 只做无损复检，不启动任何监听
#   ./rejail.sh --timeout 300  # 单轮等待秒数（--once 默认 180，常驻默认 1800）
#   ./rejail.sh --iface en5 --target-ip 10.77.0.2 --firmware 11.60
#   ./rejail.sh --pm /path/to/xxx.elf   # 指定要自动加载的 payload manager（默认 payloads/pldmgr_v0.6.6.elf）
#   ./rejail.sh --no-pm              # 不自动加载 Payload Manager（回退与清单中的 pldmgr 条目都跳过）
#   ./rejail.sh --autoload           # 只执行一次自动加载（不越狱），适合已越狱后手动重载 payload
#   ./rejail.sh --home-wait 300      # 等待用户登录进入主屏的最长秒数（默认不限，一直等到登录进主屏）
#   ./rejail.sh --always-wait        # 兼容参数，等同默认（无限等待登录进入主屏）
#   ./rejail.sh --settle 5.0         # 检测到登录后额外等待的秒数（默认 5.0，让主屏稳定再加载）
#   Ctrl-C：退出并停止监听
#
# 自动加载规则（参考 ps5-webkit-autoloader，读取的是 PS5 上的文件）：
#   越狱成功（9021 开放）后经 PS5 FTP(2121) 按优先级查找 ps5_autoloader/autoload.txt：
#     1) U 盘根目录 /mnt/usb0../mnt/usb7/ps5_autoloader/autoload.txt（最高）
#     2) 内部驱动器 /data/ps5_autoloader/autoload.txt
#   加载前会等用户登录进入主屏（比较 notification2.db 修改时间与最近 Boot up 时间），默认不限时；
#   找到 → 按清单顺序逐个下载并推送到 9021（# 注释、!毫秒 延迟），不自动启动 Payload Manager；
#   找不到 → 自动启动 Payload Manager（推 payloads/pldmgr_v0.6.6.elf；8084 已开则跳过）。
#   FTP 未运行时先把 payloads/ftpsrv.elf 推到 9021 引导，等 2121 就绪后再读 PS5 文件。

set -uo pipefail

PROJECT_DIR="/Users/songwufan/ps5-blu-point-cn"
IFACE="en5"
TARGET_IP="10.77.0.2"
FIRMWARE=""
FIRMWARE_FROM_ARG=0
FW_STATE="$PROJECT_DIR/.rejail_firmware"
TIMEOUT=""
MODE="resident"
LOG=""
PY="${PYTHON:-python3}"
PM_ENABLE=1
HOME_WAIT=""
SETTLE=""
PAYLOAD_MANAGER="${PAYLOAD_MANAGER:-$PROJECT_DIR/payloads/pldmgr_v0.6.6.elf}"

usage() {
    awk 'NR >= 2 && /^#/ { sub(/^# ?/, ""); print; next } NR >= 2 { exit }' "$0"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --once)       MODE="once"; shift ;;
        --verify)     MODE="verify"; shift ;;
        --timeout)    TIMEOUT="$2"; shift 2 ;;
        --log)        LOG="$2"; shift 2 ;;
        --iface)      IFACE="$2"; shift 2 ;;
        --target-ip)  TARGET_IP="$2"; shift 2 ;;
        --firmware)   FIRMWARE="$2"; FIRMWARE_FROM_ARG=1; shift 2 ;;
        --pm)         PAYLOAD_MANAGER="$2"; shift 2 ;;
        --no-pm)      PM_ENABLE=0; shift ;;
        --autoload)   MODE="autoload"; shift ;;
        --home-wait)  HOME_WAIT="$2"; shift 2 ;;
        --always-wait) HOME_WAIT="always"; shift ;;
        --settle)     SETTLE="$2"; shift 2 ;;
        -h|--help)    usage; exit 0 ;;
        *)            echo "未知参数：$1"; usage; exit 2 ;;
    esac
done

if [[ -z "$TIMEOUT" ]]; then
    if [[ "$MODE" == "once" ]]; then TIMEOUT=180; else TIMEOUT=1800; fi
fi

cd "$PROJECT_DIR" || { echo "找不到项目目录：$PROJECT_DIR"; exit 2; }

if [[ -t 1 ]]; then
    G=$'\033[32m'; R=$'\033[31m'; Y=$'\033[33m'; B=$'\033[1m'; N=$'\033[0m'
else
    G=''; R=''; Y=''; B=''; N=''
fi
ok()   { printf '  %s✓%s %s\n' "$G" "$N" "$*"; }
bad()  { printf '  %s✗%s %s\n' "$R" "$N" "$*"; }
warn() { printf '  %s!%s %s\n' "$Y" "$N" "$*"; }

# 列出已收录 relapse 偏移的完整越狱固件版本（从代码动态读取，避免手写清单过时）
supported_firmwares() {
    "$PY" - <<'PY' 2>/dev/null
import sys
sys.path.insert(0, '.')
from chains.relapse_offsets import RELAPSE_OFFSETS
print(' '.join(sorted(RELAPSE_OFFSETS, key=lambda v: tuple(int(x) for x in v.split('.')))))
PY
}

# 启动时确定固件版本：--firmware 显式指定则直接用；否则交互式询问（记住上次选择）
choose_firmware() {
    if (( FIRMWARE_FROM_ARG )); then
        echo "  固件版本：${FIRMWARE}（来自 --firmware）"
        return
    fi
    local versions saved default fw
    versions=$(supported_firmwares)
    [[ -n "$versions" ]] || versions="7.00 7.01 7.20 7.40 7.60 7.61 8.00 8.20 8.40 8.60 9.00 9.20 9.40 9.60 10.00 10.01 10.20 10.40 10.60 11.00 11.20 11.40 11.60 12.00 12.02 12.20 12.40 12.60 12.70 13.00 13.20 13.40 13.42 13.60"
    saved=""
    [[ -f "$FW_STATE" ]] && saved=$(tr -d ' \t\r\n' < "$FW_STATE" 2>/dev/null)
    default="${saved:-11.60}"
    if [[ " $versions " != *" $default "* ]]; then default="11.60"; fi

    if [[ ! -t 0 ]]; then
        FIRMWARE="$default"
        echo "  固件版本：${FIRMWARE}（非交互终端，使用默认/上次选择；可用 --firmware 指定）"
        return
    fi

    echo
    echo "  本工具支持完整越狱的固件版本："
    echo "  $versions"
    echo "  （13.40/13.42 暂缺 SPRX 转储，可能不可用；版本须与 PS5「设置→系统→系统软件」一致）"
    while :; do
        read -r -p "  请输入 PS5 固件版本 [回车默认 ${default}]: " fw || fw=""
        fw=$(printf '%s' "$fw" | tr -d ' \t\r\n')
        [[ -z "$fw" ]] && fw="$default"
        if [[ " $versions " == *" $fw "* ]]; then
            FIRMWARE="$fw"
            break
        fi
        echo "  ${Y}未收录的固件版本：${fw}${N}（请从上面的列表中选择）"
    done
    echo "$FIRMWARE" > "$FW_STATE" 2>/dev/null || true
    echo "  已选择固件版本：${FIRMWARE}（已记住，下次回车即可）"
}

# TCP 端口探测（用 python 的 socket，macOS/Linux 通用）
port_open() {
    "$PY" - "$1" "$2" <<'PY' >/dev/null 2>&1
import socket, sys
try:
    s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=2)
    s.close()
except OSError:
    sys.exit(1)
PY
}

# 验证越狱状态：9021 开放、9020 关闭、rootd 无残留
verify() {
    local fail=0
    echo "  ${B}[验证] PS5 ${TARGET_IP}${N}"

    local up=0
    for _ in 1 2 3; do
        if port_open "$TARGET_IP" 9021; then up=1; break; fi
        sleep 1
    done
    if (( up )); then
        ok "9021 开放 → elfldr 就绪，越狱生效"
    else
        bad "9021 未开放 → 越狱未生效"
        fail=1
    fi

    if port_open "$TARGET_IP" 9020; then
        warn "9020 仍开放（跳板线程未停，稍后会自行关闭）"
    else
        ok "9020 已关闭 → 跳板线程已停（正常）"
    fi

    local st
    st=$("$PY" ps5ctl.py status 2>&1)
    if echo "$st" | grep -q '"running": \[\]'; then
        ok "rootd 无残留任务"
    else
        warn "rootd 有残留任务：$st"
    fi

    return $fail
}

# ---- 自动加载（规则参考 ps5-webkit-autoloader；读取 PS5 上的文件）----
# 越狱成功（9021 开放）后由 auto_load.py 完成：
#   经 PS5 FTP(2121) 按优先级找 ps5_autoloader/autoload.txt：
#     U 盘根目录 /mnt/usb*/ps5_autoloader → 内部驱动器 /data/ps5_autoloader
#   找到 → 按清单逐个下载并推送到 9021（# 注释、!毫秒 延迟），不自动启动 Payload Manager；
#   找不到 → 自动启动 Payload Manager（8084 已开则跳过）。
#   FTP 未运行时先推 payloads/ftpsrv.elf 引导。
autoload_payloads() {
    local args=("$PY" auto_load.py --host "${TARGET_IP}" --pm "${PAYLOAD_MANAGER}" \
        --bootstrap "${PROJECT_DIR}/payloads/ftpsrv.elf")
    if [[ -n "${SETTLE}" ]]; then
        args+=("--settle" "${SETTLE}")
    fi
    if [[ "${MODE}" == "autoload" ]]; then
        # 手动 --autoload 通常在已进主屏后执行，不等登录事件
        args+=("--no-wait-home")
    fi
    if [[ "${HOME_WAIT}" == "always" ]]; then
        args+=("--always-wait")
    elif [[ -n "${HOME_WAIT}" ]]; then
        args+=("--home-wait" "${HOME_WAIT}")
    fi
    if [[ "${PM_ENABLE}" != "1" ]]; then
        args+=("--no-pm")
    fi
    "${args[@]}"
}

# ---- resident foreground watcher ----

dlog() { printf '[%s] %s\n' "$(date '+%m-%d %H:%M:%S')" "$*"; }

# PS5 是否在线：先查 ARP 邻居，查不到再 ping 一次（顺带建立 ARP）
ps5_online() {
    if arp -an 2>/dev/null | grep -q " $TARGET_IP "; then
        return 0
    fi
    ping -c 1 -t 1 "$TARGET_IP" 2>/dev/null | grep -q "1 packets received"
}

# 监控一次 exploit 运行
# 返回：0=日志已 DONE  2=Traceback  3=进程提前退出  4=PS5 掉线  5=超时
watch_exploit() {
    local log="$1" start off seen total
    start=$(date +%s); off=0; seen=0
    while :; do
        if [[ -f "$log" ]]; then
            total=$(wc -l < "$log" 2>/dev/null | tr -d ' ')
            total=${total:-0}
            if (( total > seen )); then
                tail -n +$((seen + 1)) "$log" \
                    | grep -E '\[LEAK\] VALID|WRITABLE|kbase=|kexp rv=|repair status=|RELAPSE: DONE|利用耗时|Traceback' \
                    | sed 's/^/    /'
                seen=$total
            fi
        fi
        grep -q "RELAPSE: DONE" "$log" 2>/dev/null && return 0
        grep -q "Traceback" "$log" 2>/dev/null && return 2
        if ! "$PY" ps5ctl.py status 2>/dev/null | grep -q '"script": "exploit.py"'; then
            grep -q "RELAPSE: DONE" "$log" 2>/dev/null && return 0
            return 3
        fi
        if ps5_online; then off=0; else off=$((off + 1)); fi
        (( off >= 15 )) && return 4
        (( $(date +%s) - start >= TIMEOUT )) && return 5
        sleep 1
    done
}

# 守护主体：PS5 每次开机/重启（9021 关闭且 PS5 上线）自动监听并越狱
daemon_loop() {
    trap 'echo; echo "  [中断] 停止监听并退出"; "$PY" ps5ctl.py stop >/dev/null 2>&1 || true; exit 130' INT TERM

    echo "================================================================"
    echo "  PS5 自动越狱（前台常驻）  固件 ${FIRMWARE} | ${IFACE} → ${TARGET_IP}"
    echo "  保持本终端开着：PS5 每次开机/重启后自动重新监听并越狱。"
    echo "  PS5 开机后在登录界面即可自动触发，无需在 PS5 上手动操作。Ctrl-C 退出。"
    echo "================================================================"
    local state="wait" log resp rc ok9021 pm_pushed=0 first_check=1
    while :; do
        # rootd 必须可用（开机早期可能还没起来）
        if ! "$PY" ps5ctl.py ping 2>/dev/null | grep -q '"ok": true'; then
            if [[ "$state" != "norootd" ]]; then bad "rootd 不可用，等待守护就绪…"; state="norootd"; fi
            sleep 3; continue
        fi
        # 网卡未就绪（刚开机 / 网线未插）
        if ! ifconfig "$IFACE" 2>/dev/null | grep -q "status: active"; then
            if [[ "$state" != "nolink" ]]; then dlog "$IFACE 未激活，等待链路…"; state="nolink"; fi
            sleep 3; continue
        fi
        # 已越狱 → 待命，直到 9021 关闭（PS5 重启/断电）
        if port_open "$TARGET_IP" 9021; then
            if [[ "$state" != "jailed" ]]; then
                if (( first_check )); then
                    dlog "9021 开放，PS5 已是越狱状态 —— 跳过重复越狱与重复加载，直接待命"
                    pm_pushed=1
                    first_check=0
                else
                    dlog "9021 开放，PS5 已越狱，待命中"
                fi
                state="jailed"
            fi
            if (( pm_pushed == 0 )); then
                if autoload_payloads; then
                    pm_pushed=1
                else
                    dlog "自动加载未成功，10 秒后重试"
                fi
            fi
            sleep 10; continue
        fi
        if [[ "$state" == "jailed" || "$state" == "wait" ]]; then
            :
        elif [[ "$state" != "offline" ]]; then
            dlog "9021 已关闭（PS5 可能已重启），重新监听"
        fi
        # PS5 不在线 → 等它开机
        if ! ps5_online; then
            if [[ "$state" != "offline" ]]; then dlog "PS5 不在线，等待开机…"; state="offline"; fi
            sleep 2; continue
        fi
        if [[ "$state" == "offline" ]]; then dlog "PS5 已上线，开始越狱"; fi

        # 清掉上一轮残留
        "$PY" ps5ctl.py stop >/dev/null 2>&1 || true
        pm_pushed=0
        first_check=0

        log="/tmp/ps5_auto_$(date +%Y%m%d_%H%M%S).log"
        resp=$("$PY" ps5ctl.py run exploit.py --log "$log" -- \
            --firmware "$FIRMWARE" --payload relapse --iface "$IFACE" \
            --target-ip "$TARGET_IP" --router-lifetime 0 -v 2>&1)
        if ! echo "$resp" | grep -q '"ok": true'; then
            dlog "启动 exploit 失败：$resp"
            sleep 3; continue
        fi
        state="running"
        dlog "PS5 在线，已启动监听（日志 ${log}）"
        echo "      ${Y}等待 PS5 开机后自动触发（登录界面即可，无需手动操作）${N}"

        watch_exploit "$log"; rc=$?
        case "$rc" in
            0)
                ok9021=0
                for _ in 1 2 3 4 5; do
                    if port_open "$TARGET_IP" 9021; then ok9021=1; break; fi
                    sleep 1
                done
                if (( ok9021 )); then
                    dlog "越狱成功：9021 开放（elfldr 就绪）；日志 $log"
                    state="jailed"
                    if autoload_payloads; then pm_pushed=1; else pm_pushed=0; fi
                else
                    dlog "日志出现 DONE 但 9021 未开放，稍后重试；日志 $log"
                    state="retry"
                fi
                sleep 3
                ;;
            2)
                dlog "exploit 异常（Traceback），清理后重试；日志 $log"
                "$PY" ps5ctl.py stop >/dev/null 2>&1 || true
                state="retry"; sleep 5
                ;;
            4)
                dlog "PS5 掉线（重启/死机），停止本轮监听，等待它回来…"
                "$PY" ps5ctl.py stop >/dev/null 2>&1 || true
                state="offline"
                ;;
            5)
                dlog "单轮等待 ${TIMEOUT}s 超时，重启监听"
                "$PY" ps5ctl.py stop >/dev/null 2>&1 || true
                state="retry"; sleep 3
                ;;
            *)
                dlog "exploit 提前退出：$(tail -n 1 "$log" 2>/dev/null | tr -d '\r')"
                "$PY" ps5ctl.py stop >/dev/null 2>&1 || true
                state="retry"; sleep 5
                ;;
        esac
    done
}

# ── 模式分发：常驻守护相关 ──────────────────────────────────
case "$MODE" in
    resident|daemon) choose_firmware; daemon_loop ;;
    once) choose_firmware ;;
    autoload) autoload_payloads; exit $? ;;
esac

# ── 0. 环境检查 ─────────────────────────────────────────────
echo "${B}[0/4] 环境检查${N}"
if "$PY" ps5ctl.py ping 2>/dev/null | grep -q '"ok": true'; then
    ok "rootd 守护进程正常（免密通道可用）"
else
    bad "rootd 不可用：/tmp/ps5rootd.sock 无响应"
    echo "    修复：launchctl kickstart -k system/com.ps5.rootd"
    exit 2
fi

if ifconfig "$IFACE" 2>/dev/null | grep -q "status: active"; then
    ok "$IFACE 链路 active"
else
    bad "$IFACE 未连接 / 未激活，请检查直连网线"
    exit 2
fi

if [[ "$MODE" == "verify" ]]; then
    echo
    if verify; then exit 0; else exit 1; fi
fi

# 安全阀：PS5 已越狱时不再重放利用链（已改过的内核上重放极易死机）
if port_open "$TARGET_IP" 9021; then
    warn "9021 已开放 —— PS5 当前已是越狱状态，跳过重新利用与自动加载（不重复越狱/加载）"
    echo
    if verify; then exit 0; else exit 1; fi
fi

# ── 1. 启动监听 ─────────────────────────────────────────────
echo
echo "${B}[1/4] 启动监听${N}"
"$PY" ps5ctl.py stop >/dev/null 2>&1 || true

if [[ -z "$LOG" ]]; then
    LOG="/tmp/ps5_rejail_$(date +%Y%m%d_%H%M%S).log"
fi
resp=$("$PY" ps5ctl.py run exploit.py --log "$LOG" -- \
    --firmware "$FIRMWARE" --payload relapse --iface "$IFACE" \
    --target-ip "$TARGET_IP" --router-lifetime 0 -v 2>&1)
if ! echo "$resp" | grep -q '"ok": true'; then
    bad "启动失败：$resp"
    exit 2
fi
ok "已启动 exploit.py（$(echo "$resp" | sed -n 's/.*"pid": *\([0-9]*\).*/pid=\1/p')）"
ok "日志：$LOG"
ok "路由保护已内置：网关置 0.0.0.0 + 删除 $IFACE 默认路由，不抢 en0 外网"

# ── 2. 等待 PS5 触发（实时输出关键节点）─────────────────────
echo
echo "${B}[2/4] 等待 PS5 触发${N}"
echo "      ${Y}等待 PS5 开机后自动触发（登录界面即可，无需在 PS5 上手动操作）${N}"
echo "      超时 ${TIMEOUT}s（Ctrl-C 可中止，监听会保留）"
echo

start=$(date +%s)
seen=0
result="timeout"

while :; do
    if [[ -f "$LOG" ]]; then
        total=$(wc -l < "$LOG" 2>/dev/null | tr -d ' ')
        total=${total:-0}
        if (( total > seen )); then
            tail -n +$((seen + 1)) "$LOG" \
                | grep -E '\[LEAK\] VALID|WRITABLE|kbase=|kexp rv=|repair status=|RELAPSE: DONE|利用耗时|Traceback' \
                | sed 's/^/  /'
            seen=$total
        fi
        if grep -q "RELAPSE: DONE" "$LOG" 2>/dev/null; then
            result="done"; break
        fi
        if grep -q "Traceback" "$LOG" 2>/dev/null; then
            result="error"; break
        fi
    fi

    if ! "$PY" ps5ctl.py status 2>/dev/null | grep -q '"script": "exploit.py"'; then
        if grep -q "RELAPSE: DONE" "$LOG" 2>/dev/null; then
            result="done"
        else
            result="exited"
        fi
        break
    fi

    if (( $(date +%s) - start >= TIMEOUT )); then
        result="timeout"; break
    fi
    sleep 0.5
done

elapsed=$(( $(date +%s) - start ))
echo

# ── 3. 判定 + 4. 验证 ───────────────────────────────────────
case "$result" in
    done)
        ok "日志出现 RELAPSE: DONE（收到 Solicit 后约 ${elapsed}s 内完成）"
        echo
        echo "${B}[3/4] 利用链完成，等待进程退出${N}"
        for _ in 1 2 3 4 5; do
            "$PY" ps5ctl.py status 2>/dev/null | grep -q '"script": "exploit.py"' || break
            sleep 1
        done
        ok "监听线程已退出"
        echo
        echo "${B}[4/4] 验证越狱状态${N}"
        if verify; then
            echo
            autoload_payloads
            echo
            printf '  %s== 结果：越狱成功，elfldr 已在 %s:9021 等待 payload ==%s\n' "$G" "$TARGET_IP" "$N"
            echo "  日志：$LOG"
            exit 0
        else
            echo
            printf '  %s== 结果：日志显示完成但验证未通过，请检查日志：%s ==%s\n' "$R" "$LOG" "$N"
            exit 1
        fi
        ;;
    timeout)
        bad "等待超时（${TIMEOUT}s 内日志未出现 RELAPSE: DONE）"
        echo "    排查：PS5 网络设置是否仍是自动(DHCP)？PS5 是否已开机并完成网络初始化？"
        echo "    日志尾部："
        tail -n 8 "$LOG" 2>/dev/null | sed 's/^/      /'
        "$PY" ps5ctl.py stop >/dev/null 2>&1 || true
        echo "    已清理残留监听，可重试：./rejail.sh --once"
        exit 2
        ;;
    error)
        bad "exploit.py 抛出异常（Traceback）"
        grep -n -A3 "Traceback" "$LOG" 2>/dev/null | tail -n 12 | sed 's/^/      /'
        "$PY" ps5ctl.py stop >/dev/null 2>&1 || true
        echo "    已清理残留监听；若 PS5 已死机请断电重启后再跑。"
        exit 2
        ;;
    *)
        bad "exploit.py 在完成前退出"
        echo "    日志尾部："
        tail -n 10 "$LOG" 2>/dev/null | sed 's/^/      /'
        "$PY" ps5ctl.py stop >/dev/null 2>&1 || true
        exit 2
        ;;
esac
