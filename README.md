# ps5-blu-point-cn（DHCPv6 预认证远程代码执行）

> **作者：** 品技论坛 - songwufan　**QQ：** 396989406

针对 PlayStation 5 的预认证远程代码执行利用链，漏洞位于 `libSceNet.sprx` 的 DHCPv6 客户端。只需处于同一局域网，无需用户交互，PS5 发起网络连接时即可触发。

https://github.com/user-attachments/assets/3fa6a87e-b61e-4d9c-bab6-b09c4fc2942c

**已在 PS5 系统软件 14.42 中修复。** 越界读取与栈溢出均已被修补。本版本仅供教育与归档研究 —— 若 PS5 为 14.42 或更高版本，这些漏洞已不存在。

> **系统稳定性不作保证。** 本利用会劫持 `libSceNet` 定时器管理器线程中的 DHCPv6 定时器回调，并通过堆解链破坏定时器链与会话链表。虽然 `repair_net_state` 会清零被破坏的数据结构并释放 sceNetSync(3) 互斥锁，但被劫持的线程要么在无限睡眠中停机（halt），要么经 `scePthreadExit` 退出，网络栈内部仍会处于非标准状态。利用后登录 PSN、「测试互联网连接」及高网络负载操作可能出现异常或崩溃。完全断电重启可恢复网络栈到正常状态；越狱状态在重启后失效，需要重新越狱。

## 本版本说明（v2.0.0 上游纯净引擎版）

自 v2.0.0 起，利用引擎源码 **逐字跟随上游 `Gl0ttis/ps5-blu-point`**（`rop.py`、`offsets.py`、`kaslr_leak.py`、`chains/relapse.py`、`chains/relapse_stages.py`、`chains/relapse_offsets.py`、`tools/*` 与 `external/*` 与上游最新 commit `86f1dd3c` 完全一致），不再携带本地引擎改动；上游的 2.00–14.00 全量固件偏移、`mov rdx,rsi` RSI 覆写回退、约 36 分钟停机修复与 2.xx–5.xx `sync_obj_ptr` 修复均已内置。本地只保留**使用方式**：`ps5jail.py` 一键启动器、Windows exe 打包、全自动网卡/目标识别（`netenv.py`）、登录后自动加载 ELF（`auto_load.py`）、热更新（`hotupdate.py`）与全中文界面。`exploit.py`、`poc.py`、`vuln_test.py` 保留上游同一套利用逻辑，另含汉化与使用层增强（常驻监听与 Release 清租约、重发 Solicit 补发、`netenv` 网络层、2 个 `derive_N` 候选之外的 0x118 对齐补偿、软路由 DUID-LL 诊断等）。

## 漏洞详情

`libSceNet.sprx` 中的三个串联漏洞：

1. **IA_NA 选项解析越界读取** —— 泄露堆元数据，一次交互即可绕过 ASLR
2. **DNS 服务器地址处理栈缓冲区溢出** —— 9 个 DNS 选项经 MOVBE 索引存储溢出 16 项缓冲区，覆盖传入 `FreeChunk` 的指针
3. **NetPool 分配器不安全解链** —— 缺少 fd/bk 校验，提供任意地址写原语

## 支持的固件

通过静态分析（MOVBE 指令簇 + 解链模式 + IA_NA 解析）确认，三个漏洞在 **2.00 至 14.23** 的所有 libSceNet 二进制中均存在。14.42 已修补。

| 范围 | 版本 | 利用链 | 实机验证 |
|-------|------|--------|----------|
| **2.00–5.50** | 19 个版本 | **完整越狱**（`mov rdx,rsi` 回退 + LC R8 JOP） | 5.02（KASLR 泄露已确认） |
| **6.00–7.61** | 9 个版本 | **完整越狱**（LC R8 JOP 回退） | 7.20、7.40、7.61 |
| **8.00–13.60** | 28 个版本 | **完整越狱**（DHCPv6 → KASLR → relapse → kexec） | 9.40、11.40、12.70、13.20、13.60 |
| **14.00** | 1 个版本 | **DHCPv6 RCE**（用户态 PoC） | 通知 RCE 已在零售机实测；14.00 已修补 relapse |
| 14.10–14.23 | — | 已确认漏洞存在，偏移量未推导 | — |
| 14.40 | — | **未知** | 需用漏洞检测确认是否已修补 |
| **14.42+** | — | **已修复** | 越界读取与栈溢出均已修补 |

`offsets.py` 收录 **57 个固件版本（2.00–14.00）** 的用户态偏移量，其中 56 个带 relapse 内核偏移量（2.00–13.60）。有 SPRX 转储的版本全部通过自动化 ROP 链重放（含系统调用参数校验、GOT 解析与 NID 校验；2.20/2.25/2.26 与 13.40/13.42 缺少 SPRX 转储，用户态按相邻版本推定）。

## 新版用法速览

无需静态 `10.77.0.x` 地址、无需交叉网线、无需硬编码 `eth0`。工具在 Linux、macOS、Windows 上自动识别活动网卡、本机 IPv4/IPv6 网段、RA 前缀以及 PS5 的 IPv4 地址。

| 场景 | 命令（Linux / macOS） |
|------|----------------------|
| PS5 与电脑在同一路由器 LAN / 交换机 / Wi-Fi（任意网段） | `sudo python3 exploit.py --payload relapse` |
| 任意固件漏洞检测 | `sudo python3 vuln_test.py` |
| 仅弹窗通知 PoC | `sudo python3 poc.py` |
| 指定网卡 | `sudo python3 poc.py --iface en0` |
| 自动发现不到 PS5 IPv4 时 | `sudo python3 poc.py --arp-scan` 或 `--target-ip 192.168.1.23` |
| 共享局域网下不充当默认路由器 | `sudo python3 exploit.py --router-lifetime 0` |
| 电脑与 PS5 分属不同网段（路由器 DHCPv6 中继） | `sudo python3 exploit.py --relay --target-ip <PS5的IPv4>` |
| 查看检测到的网卡与默认路由 | `python3 poc.py --list-ifaces` |

Windows（管理员 PowerShell，无需 Scapy / Npcap）：`python exploit.py --ifindex 2`，其余参数一致。

**Windows 一键版 `ps5-blu-point-cn.exe`**（根目录，9.5 MB，内置 Python，无需安装 Python、Scapy 或 Npcap；首次运行在弹出的防火墙提示中允许）：

```bat
ps5-blu-point-cn.exe :: 常驻监听：输入 PS5 IP 并选网卡后，开机自动越狱 + 自动加载（已越狱则跳过）
ps5-blu-point-cn.exe --firmware 11.60
ps5-blu-point-cn.exe --verify
ps5-blu-point-cn.exe --autoload
ps5-blu-point-cn.exe --once
ps5-blu-point-cn.exe --target-ip 192.168.0.108 :: 可选：直接指定 PS5 IP
```

启动流程（双击 / 无参数）：

1. **输入 PS5 IPv4**（在 PS5「设置 → 网络 → 连接状态」查看）。直接回车 = 沿用上次记住的 IP；首次没有记录时直接回车 = 自动扫描网段（Windows `SendARP`，无需 Npcap），按 Sony MAC 前缀或 9021 端口识别。
2. **选择网卡**：按 PS5 IP 所在网段自动匹配有线直连网卡作为默认项，并列出全部网卡（含未连接/网线被拔出的适配器，标注 `[Disconnected]`，仍可输入编号选择）。直接回车用默认；选中未连接的网卡会提示插线并等待其就绪。
3. **选择固件版本**：列出支持的版本，默认沿用上次选择，输入编号或直接回车即可；`--firmware` 可跳过询问。
4. 进入常驻监听：PS5 开机或重新联网即自动越狱并加载 payload；已越狱（9021 已开放）则跳过，不再重复越狱。PS5 离线期间每 5 秒重扫网段，IP 变化会自动更新。

记忆位置：`%USERPROFILE%\.rejail_target`（IP）、`.rejail_iface`（网卡）、`.rejail_firmware`（固件）。参数 `--target-ip` / `--iface` / `--ifindex` / `--firmware` 可覆盖对应选择；`--no-prompt` 跳过所有交互（全自动）。网段内发现多台设备时启动时会列出编号供选择。若 PS5 使用手动 IP（例如 PS5 `192.168.0.108`），把 Windows 直连网卡配成同一网段（如 `192.168.0.100/24`），DNS/默认网关可留空。

源码构建：Windows 上运行 `build_win.bat`（需 `payloads/` 与 `external/` 目录）；macOS 上可用 CrossOver Wine 交叉打包（本仓库 exe 即如此构建）。`ps5-blu-point-cn.exe` 是发布附件，不入版本库。

随后直接开启 PS5 即可（到登录界面即会自动触发越狱；**autoload.txt 中的 ELF 会等到你登录进入主页后才开始加载**，判定依据为 `messages.db` 的修改时间晚于本次开机，登录界面停留多久都不会提前加载）。

### Docker（Linux 主机 / NAS / 软路由）

提供 `Dockerfile` 与 `docker-compose.yml`，镜像只含 Python 3.12 + `ip`/`ping`，无 pip 依赖、无 Scapy/Npcap。**仅适用于 Linux 宿主机**（使用 `--network host` 共享宿主机局域网接口与端口）；Docker Desktop（macOS/Windows）运行在虚拟机中，容器拿不到真实局域网的二层链路，发出的 RA 无法到达 PS5，请改用 exe 或源码版。

```bash
# 方式一：加载发布的多架构镜像后直接运行（交互式；首次自动列出网卡/固件）
docker load -i ps5-blu-point-cn-docker-amd64.tar.gz   # 或 ps5-blu-point-cn-docker-arm64.tar.gz
docker run --rm -it --network host --cap-add NET_RAW --cap-add NET_ADMIN \
  -v "$PWD/docker-data:/data" ps5-blu-point-cn:2.0.0

# 方式二：用 compose（首次交互运行；常驻前在 compose 里取消 command 注释）
docker compose run --rm ps5-jail
docker compose run --rm ps5-jail --list-ifaces

# 方式三：从源码构建（默认官方源；国内网络可指定镜像加速）
docker build --build-arg BASE_IMAGE=dockerproxy.net/library/python:3.12-slim-bookworm \
  -t ps5-blu-point-cn:2.0.0 .
```

- 交互流程与 Windows exe 一致：列出宿主机可见网卡 → 选直连/同 LAN 的网卡（多网口或软路由常见 `br-lan`、`ovs_eth0`、`eth0`）→ 选固件 → 常驻监听（PS5 重启/联网后自动越狱并自动加载 ELF）。
- 非交互 / 常驻：在参数后追加 `--iface eth0 --firmware 11.60 --target-ip 10.77.0.2 --no-prompt`（compose 用户取消 `command:` 一行的注释）；`--no-prompt` 未给 `--firmware` 时沿用上次记录/默认 11.60。
- 持久化：`/data` 保存记住的网卡/固件/PS5 IP 与热更新缓存（compose 中映射到 `./docker-data`）。首次运行若目录不存在会自动创建。
- 常用检查：`docker compose run --rm ps5-jail --verify --target-ip 10.77.0.2`、`--autoload`、`--update`；离线或不想联网热更新：`-e PS5JAIL_NO_HOT=1`。
- 共存注意：宿主机若已有 DHCPv6 服务（`odhcpd`、`dnsmasq`、`systemd-networkd` 的 DHCPv6 客户端等），会占用 UDP 546/547 或抢答 RA，请在所选 LAN 口停用其 DHCPv6/RA，或换一个干净网口。容器需要 `root + NET_RAW + NET_ADMIN + host 网络`，等价于宿主机网络权限，请仅在可信局域网使用。
- 架构：发布 tar 提供 `linux/amd64` 与 `linux/arm64`（适配 x86/ARM NAS 与软路由）；`Dockerfile` 所用基础镜像同时支持 `linux/arm/v7`，可自行 `docker buildx build --platform linux/arm/v7 -t ps5-blu-point-cn:2.0.0 .` 构建。

### 热更新（自动获取上游最新支持）

默认开启：启动时与常驻监听的 PS5 离线等待期间，每 6 小时最多检查一次上游仓库 `Gl0ttis/ps5-blu-point` 的最新提交，有新提交时自动下载并启用，保存在 `%USERPROFILE%\.ps5-blu-point-cn\hot\`（Linux/macOS 为 `~/.ps5-blu-point-cn/hot/`）。断网、限流或校验失败时静默回退到内置版本（30 分钟后重试），不影响越狱。

- **覆盖范围（全量 + 三方合并）**：上游 commit 中的 **所有文件** 都会进入本地热更体系 —— 纯数据 / 无本地修改的文件（`offsets.py`、`kaslr_leak.py`、`chains/relapse_offsets.py`、`external/`、`tools/` 及上游未来新增的模块/目录）直接写入 `hot/` 由 import 查找器优先加载；**含汉化与使用层修改的核心文件（`exploit.py`、`poc.py`、`vuln_test.py`）走三方合并**：以构建时内嵌的上游基线为准，把上游新文件与内置本地版自动合并（diff3），上游修复跟进来、汉化与使用功能不丢失；`rop.py`、`chains/relapse*.py` 与上游逐字一致，上游更新直接热替换生效（同样经过合并校验，本地日后有改动也自动保留）。
- **三方合并细节**：本地未改动的区域跟随上游；上游未改动 / 双方一致的保留本地；双方都改且不同则冲突保留本地版并明确提示冲突文件与处数；合并结果需通过语法校验 + 未赋值先使用语义校验 + 接口回归校验（本地顶层符号不得丢失）才热加载，失败则回落内置版并把上游版镜像到 `hot/upstream_mirror/` 供参考。
- **本地版本感知**：清单记录构建时本地核心文件指纹（`local_fp`）。升级程序（内置代码更新）后指纹不匹配，旧热覆盖层**自动失效**并回落内置版，联网后自动按新本地版重新合并，不会用旧合并产物盖掉内置新修复。
- **文件级完整性校验**：清单记录 `hot/` 每个文件的 SHA-256（`file_hashes`），加载前逐一校验；文件缺失、被改动或损坏时整体回落内置版本，避免新旧版本混用。
- **唯一例外**：`chains/__init__.py` 永不热替换（内置包 + 热子模块的混合加载才安全），上游对该文件的改动仅镜像 + 告警。本地专属模块（`ps5jail.py`、`auto_load.py`、`hotupdate.py`、`netenv.py`、`verify.py`、`rootd.py` 等）同样永不从热补丁加载，上游同名新文件不会遮蔽本地工具。
- **内置版不受影响**：合并失败或被禁用时，核心利用链（上游约 36 分钟停机修复已内置）与深度本地化文件全部走内置版本；旧版热补丁遗留的钉死文件会自动清理。
- **安全防线**：可直接热替换的 .py 先经 `compile()` 校验；标准库名永不从热补丁加载；单文件 32MB / 单次更新 256MB 体积上限（逐块读取即时限制）；临时目录解压 + 原子替换；下载失败自动重试一次。
- **跨进程互斥**：后台线程与 exploit 子进程通过 `refresh.lock` 互斥，不会并发写 `hot/`；持锁进程异常退出或锁超时（10 分钟）会被自动清理。
- **常驻监听期间**：PS5 离线等待时每轮循环顺带在后台线程检查（受 6 小时间隔限制，不阻塞轮询；检测到有越狱子进程在跑时不替换文件），新补丁在下一次拉起 exploit 时生效，无需重启窗口。升级本地版本后即使未满 6 小时也会立即重新检查一次。
- **手动立即更新**：`ps5-blu-point-cn.exe --update`（源码版 `python3 ps5jail.py --update`），显示结果后退出，并列出本次**更新 / 新增 / 移除**的文件（`--update` 详细模式）；启动横幅也会标出当前热补丁版本。
- **状态诊断**：源码版可运行 `python3 hotupdate.py` 查看热补丁状态、本地指纹是否匹配、三方合并与冲突处数、上次变更、上次检查时间；`python3 hotupdate.py --update` 效果同 `--update`。
- **跳过本次联网检查**：`--no-update`；**完全禁用热更新**：设置环境变量 `PS5JAIL_NO_HOT=1`。
- **更换更新源**（例如你自己的 fork）：设置环境变量 `PS5JAIL_UPDATE_REPO=owner/repo`。

| 参数 | 说明 |
|------|------|
| `--firmware 版本` | PS5 系统版本（默认启动时交互式询问并记住上次选择；`--firmware` 可跳过询问直接指定，如 `--firmware 11.60`、`--firmware 13.60`）。**必须与 PS5 实际系统版本一致**；版本不匹配会导致利用链崩溃或关机 |
| `--iface auto` *(默认)* | 选择默认路由网卡；也可指定任意名称（`en0`、`eth0`、`Ethernet 7`） |
| `--ifindex N` | 网卡索引（Windows：来自 `Get-NetAdapter`） |
| `--target-ip IP` | 覆盖 PS5 IPv4 自动发现 |
| `--arp-scan` | Ping 扫描本地 IPv4 网段以学习 PS5 的 MAC→IPv4 映射 |
| `--ra-prefix 前缀` | 覆盖 RA 通告的 /64 前缀（默认取网卡自身 IPv6 前缀，否则回退到 `2001:db8::`） |
| `--router-lifetime N` | RA 路由器生存时间（秒，默认 `1800`；共享 LAN 建议设为 `0`） |
| `--relay` | 接受路由器的 RFC 8415 DHCPv6 Relay-Forward 并以 Relay-Reply 回复 |
| `--list-ifaces` | 列出活动网卡（索引/IPv4/MAC/链路本地地址）与默认路由并退出 |
| `-v` | 详细日志：数据包 / RA / 邻居发现（`poc.py`、`exploit.py`） |
| `--update` | 立即检查并从上游热更新偏移量 / 利用链 / 载荷，显示结果后退出（无需管理员） |
| `--no-update` | 本次启动跳过联网检查热更新（仍加载已下载的热补丁） |

## 网络配置

工具在本机充当伪造 DHCPv6 服务器。无需静态 `10.77.0.x` 配置：**任意网卡与任意 IPv4/IPv6 网段均可用**，包括通过普通家用路由器连接的 PS5。

### 快速配置（路由器 LAN / 同一二层网络）

1. 将 PS5 接入路由器（有线或 Wi-Fi），网络设置保持 **自动（DHCP）**；将电脑接到 **同一路由器 / LAN**（或同一交换机 / Wi-Fi）。无需交叉网线、无需手动 IP、无需静态路由。

2. 不带网卡或 IP 参数直接运行 —— 默认 `--iface auto` 会选中持有默认路由的网卡，从该网卡的真实 IPv6 前缀推导 RA 前缀，并通过 NDP/ARP 邻居表自动学习 PS5 的 IPv4 地址：
   ```bash
   sudo python3 poc.py
   ```

3. 在 PS5 上触发 **「测试互联网连接」**（或开机启用网络）。PS5 会向 `ff02::1:2` 发送 DHCPv6 Solicit，工具以特制 Advertise/Reply 响应触发漏洞。

自动识别需要辅助时的可用选项：

```bash
python3 poc.py --list-ifaces                 # 查看网卡与默认路由
sudo python3 poc.py --iface en0              # 指定网卡（macOS/Linux）
sudo python3 poc.py --ifindex 2              # 按索引指定（Windows）
sudo python3 poc.py --target-ip 192.168.1.23 # 手动指定 PS5 IPv4
sudo python3 poc.py --arp-scan               # Ping 扫描本地网段学习 PS5 MAC→IPv4
sudo python3 poc.py --router-lifetime 0      # 不把本机通告为默认路由器
sudo python3 poc.py --ra-prefix 2001:db8::   # 覆盖 RA 前缀
```

### 主机与 PS5 之间隔着路由器（不同网段）

DHCPv6 Solicit 与 Router Advertisement 均为链路本地组播（`ff02::1:2`、`ff02::1`），无法自行穿越路由器。若电脑与 PS5 处于 **不同 IPv4/IPv6 子网**，请将路由器配置为 **DHCPv6 中继代理**，把 UDP/547 转发到本机的单播 IPv6 地址。工具支持 RFC 8415 `Relay-Forward` / `Relay-Reply`，会自动解包与封包内层 DHCPv6 消息：

```bash
sudo python3 exploit.py --relay --target-ip <PS5的IPv4> --iface <本机网卡>
```

- 路由器需能到达本机 IPv6 地址的 UDP/547，且本机需能路由到 PS5 的 IPv4 地址（供 9020 端口的 TCP 跳板使用）。
- 由于 RA 无法穿越路由器，请在 PS5 上触发 **「测试互联网连接」**，由中继转发其 Solicit。

> **注意：** 在共享局域网发送 M=1/O=1 的 Router Advertisement 可能使其他 IPv6 主机请求 DHCPv6 地址。使用 `--router-lifetime 0` 可避免把本机通告为默认路由器；M/O 标志仍会触发 PS5 发起 DHCPv6。

## 文件

| 文件 | 用途 |
|------|------|
| `netenv.py` | 跨平台网络层：网卡/RA 前缀/目标 IP 自动发现、NDP/ARP 邻居查询、DHCPv6 中继支持 |
| `ps5jail.py` | Windows 一键版入口：PS5 IP 自动发现、网卡选择、常驻监听、越狱后自动加载载荷 |
| `hotupdate.py` | 热更新：从上游拉取最新版本（数据文件直接热替换，核心文件三方合并保留个性化）并优先加载 |
| `vuln_test.py` | 与固件无关的漏洞检测器 —— 确认越界读取与 DNS 溢出，无需偏移量 |
| `poc.py` | 概念验证 RCE —— 在 PS5 屏幕上显示攻击者可控的通知 |
| `exploit.py` | 完整利用链 —— ASLR 绕过、GOT 泄露、ROP、TCP 跳板、KASLR 泄露、内核利用、越狱 |
| `offsets.py` | libSceNet、libSceLibcInternal、libkernel_sys 与内核的各固件偏移量（57 个版本，与上游逐字一致） |
| `rop.py` | ROP 链构建器，按固件版本选择 gadget（`set_r8`、`set_args`、`pop_rdx` 回退） |
| `kaslr_leak.py` | KASLR 泄露载荷（路由套接字技巧） |
| `chains/` | Relapse 内核利用（AIO multi-wait UAF、sysctl 读写、提权、kexp + elfldr） |
| `tools/verify_offsets.py` | 对照原始 SPRX 文件离线校验全部偏移量的字节模式 |
| `tools/replay_chain.py` | 在 Unicorn 中重放 ROP 链，校验系统调用参数并跟踪 fd |
| `external/` | 第三方载荷：[kexp](https://github.com/ufm42/kexp)、[elfldr](https://github.com/ps5-payload-dev/elfldr)、提权后 shellcode |
| `Dockerfile` / `docker-compose.yml` | Linux 主机的 Docker 镜像定义与编排（host 网络 + 原始套接字能力，含持久化 `/data`） |

## 用法

所有工具均需 root/管理员权限以创建原始 ICMPv6 套接字（发送 RA）。Linux/macOS 使用 `sudo`；Windows 以管理员 PowerShell 运行（走原始 ICMPv6 套接字，无需 Scapy / Npcap）。

所有工具共用同一套网络参数（`--iface auto`、`--ifindex`、`--target-ip`、`--ra-prefix`、`--router-lifetime`、`--arp-scan`、`--relay`、`--list-ifaces`）。

### 漏洞检测（任意固件）

确认越界读取与 DNS 栈溢出是否存在，无需偏移量。

```bash
# Linux / macOS（自动网卡 + 自动目标）
sudo python3 vuln_test.py

# 仅测试越界读取（非破坏性）
sudo python3 vuln_test.py --test oob

# 仅测试 DNS 溢出（会导致 PS5 网络栈崩溃）
sudo python3 vuln_test.py --test overflow

# Windows（管理员 PowerShell）
python vuln_test.py --ifindex 2
```

随后开启 PS5 即可（开机联网即会发送 DHCPv6 Solicit；也可手动触发「测试互联网连接」）。

### 概念验证 RCE

在 PS5 屏幕上显示攻击者可控的通知消息。

```bash
sudo python3 poc.py
sudo python3 poc.py --firmware 12.70
sudo python3 poc.py -v          # 详细数据包 / RA 日志

# Windows（管理员 PowerShell）
python poc.py --ifindex 2
```

随后开启 PS5 即可（开机联网即会发送 DHCPv6 Solicit；也可手动触发「测试互联网连接」）。

### 完整利用

运行完整利用链：ASLR 绕过、代码执行、KASLR 泄露、内核提权、越狱载荷投递。

```bash
sudo python3 exploit.py --payload relapse
sudo python3 exploit.py --firmware 9.00
sudo python3 exploit.py --dry-run   # GOT 泄露后停止，打印库基址
```

随后开启 PS5 即可（开机联网即会发送 DHCPv6 Solicit；也可手动触发「测试互联网连接」）。从首个 Solicit 到完成约需 16 秒。

### 查找网卡

```bash
python3 poc.py --list-ifaces       # Linux / macOS / Windows
```

```powershell
Get-NetAdapter | Format-Table Name, InterfaceIndex, Status, LinkSpeed
```

将名称传给 `--iface`，或将 `InterfaceIndex` 传给 `--ifindex`。

## 运行环境

- Python 3.8+
- Linux / macOS / Windows：需 root / 管理员权限以发送原始 ICMPv6 套接字（`sudo`）；Linux/macOS 无需额外 Python 包
- Windows：以管理员身份运行即可，无需额外 Python 包或 Npcap；用源码 `python ps5jail.py` 运行时若当前不是管理员，会自动弹出 UAC 申请提权并以管理员身份重新启动自身（`exploit.py`/`poc.py`/`vuln_test.py` 同样）；若直连 PS5 的网卡禁用了 IPv6，请在适配器属性中启用（发送 RA 需要链路本地 IPv6 地址）
- 路由器 LAN 模式：PS5 与主机处于同一二层域（交换机、路由器 LAN 口或 Wi-Fi）；跨网段模式：路由器需配置 DHCPv6 中继
- Docker（仅 Linux 宿主机 / NAS / 软路由）：`--network host --cap-add NET_RAW --cap-add NET_ADMIN`，镜像内已装所需系统工具，无需另装 Python；macOS/Windows 的 Docker Desktop 因网络隔离不能使用（请用 exe 或源码版），详见下文 Docker 章节

## 工作原理

1. **Router Advertisement** —— 触发 PS5 发起 DHCPv6
2. **交互 1** —— 超长 Advertise 泄露堆指针（绕过 ASLR）
3. **交互 2** —— DNS 溢出 + 伪造块解链 + 定时器链，GOT 泄露揭示 `libSceLibcInternal` 与 `libkernel` 基址
4. **交互 2b** —— 缓冲区覆写布置延迟定时器，经 `LC_PIVOT` 栈切换到 ROP 链
5. **TCP 跳板** —— ROP 打开 TCP 监听端口，接受连接并读取下一阶段载荷
6. **KASLR 泄露** —— 路由套接字技巧泄露内核返回地址
7. **Relapse** —— AIO multi-wait mode-0 UAF、sysctl OID 破坏、内核读写、提权、kexp + elfldr 启动

## 作者

- 品技论坛 - songwufan
- QQ：396989406

## 致谢

- 内核利用技术（relapse/AIO UAF）及 [wobkot](https://github.com/ufm42/wobkot) 由 ufm42 提供
- [kexp](https://github.com/ufm42/kexp) 内核利用载荷由 ufm42 提供
- [elfldr](https://github.com/ps5-payload-dev/elfldr) ELF 加载器由 ps5-payload-dev 提供
- [Dr.Yenyen](https://github.com/DrYenyen) 提供领域知识与测试支持

## 许可

本项目仅供教育与研究使用，请负责任地使用。
