# 重邮校园网聚合插件 · CQUPT CampusNet

重庆邮电大学校园网多线路聚合插件，基于 OpenWrt 实现自动认证、掉线重连、负载均衡与 CAKE 下载队列管理，支持最多 20 条线路。

> 本项目由个人独立开发，非重庆邮电大学官方项目，与学校无隶属关系。

在 LuCI 里管理校园网认证、虚拟线路和下载队列。适用于已有 MWAN3 配置、使用兼容 Dr.COM Web Portal 的 BleachWrt x86_64 环境。请仅在获准管理的网络、账号和线路范围内使用，遵守校园网的终端数与并发限制。

**v0.10.1 预发布** 支持 1 个固定主接口和最多 19 个 MACVLAN 接口。20 条是软件管理上限。验证范围包括界面模拟、线路映射、规则生成和 IPK 构建，尚无 20 条实线同时运行的结果。升级不会自动增加线路。

下载源码后可直接打开 [preview.html](preview.html) 查看模拟界面。只用虚构数据体验，勿填写真实密码。

## 网络搭建思路

### 群晖 NAS 五线部署示例

~~~mermaid
flowchart TD
    A[校园网] --> B[NAS 物理网口 · WAN]
    subgraph NAS["群晖 NAS · DS1819+"]
        B --> C[虚拟交换机]
        C --> D[OpenWrt 虚拟机]
        D --> E[5 条认证线路]
        E --> F["MWAN3 + CAKE"]
        F --> G[LAN 网桥]
        G --> H[群晖 DSM]
        G --> I[NAS 物理网口 · LAN]
    end
    I --> J[小米路由器 AP]
    J --> K[手机]
    J --> L[游戏电脑]
    J --> M[其他无线设备]
    G -.-> N[AutoDL 服务器 1]
    G -.-> O[AutoDL 服务器 2]
~~~

图中以 5 条认证线路为例。小米路由器通过 NAS 的 LAN 网口提供无线接入。虚线表示两台 AutoDL 服务器在局域网中的逻辑接入，实际接线可经过交换机。

NAS 承载 OpenWrt 虚拟机，OpenWrt 是局域网默认网关。给 WAN 和 LAN 分配独立的虚拟交换机，先从虚拟机控制台核对 MAC 和接口顺序，避免把管理网桥接到校园网。无线设备使用 AP 模式，由主路由提供 DHCP。保留独立的 NAS 管理路径，虚拟机停机时仍可登录管理。

先让单条主线路正常上网，再验证 MWAN3 策略，然后逐条添加获准的线路。MACVLAN 共享物理网口。多连接可以利用不同线路，单个 TCP 连接仍受单线带宽限制。千兆网口、宿主机 CPU、虚拟队列与上游策略都会影响实际吞吐量。

## 安装前核对

- 目标为 x86_64、musl、传统 LuCI Lua、fw3/iptables、MWAN3 2.8 系列。依赖见 [build.py](build.py)。认证进程需要 Node、Python 3、隔离进程能力及 [portal.py](root/usr/lib/campusnet/portal.py) 中列出的库。未验证 fw4、其他架构或其他认证页面。
- 固定主设备 eth2，逻辑接口 wan，内网 br-lan 和 /24。MWAN3 需有 wan_m1_w3、balanced、指向 balanced 的 default_rule 和主线路 IPv4 跟踪地址。插件依赖现有标记掩码 0x3f00。避免与其他 eth2 入口整形共用。
- 认证入口、页面脚本、服务商后缀及端口具有站点依赖。修改 IP 不能自动适配其他学校。先检查认证表单与本项目是否兼容。
- 仅通过可信 HTTPS 使用 LuCI。管理页面具有读取保存密码的能力。认证门户本身使用 HTTP，管理页 HTTPS 无法保护该段传输。审查站点和脚本后再使用。请勿公开配置、凭据、日志、构建包或包含账号的截图。

## 构建与安装

公开版只发布源码。需要 Python 3.10+、Node.js 及 npm。下面使用文档专用地址演示构建，请先替换为授权门户的 IPv4 地址和实际 LAN 网段。构建会在临时目录注入参数并生成站点专用 IPK。

~~~sh
npm ci --prefix portal
python3 build.py --portal 192.0.2.1 --lan 198.51.100.0/24
~~~

在维护窗口操作。先备份 network、firewall、mwan3、rc.local、已有插件配置及私有凭据目录，妥善保管离线副本。将自行构建的 IPK 传到路由器 /tmp 后执行：

~~~sh
opkg install /tmp/luci-app-campusnet_0.10.1-1_x86_64.ipk
/etc/init.d/campusnet enable
/etc/init.d/campusnet restart
/usr/libexec/campusnet status
~~~

全新安装仅有主线路且没有配置文件时，可在路由器上初始化管理列表。已有线路的环境先核对清单，避免覆盖。

~~~sh
test -e /etc/campusnet.lines || printf '%s' 'wan:0' > /etc/campusnet.lines
~~~

打开「服务 → 重邮校园网聚合」。核对 eth2，编辑账号、密码与服务商，确认登录须知后保存。自动重连可单独关闭。添加线路时优先使用最小空闲编号。主接口保留，删除虚拟线路会中断该线路连接。网络重载可能导致其他线路短暂波动。修改后检查 mwan3 status 和实际出网情况。

## 延迟和性能

高级功能中的均衡开关会暂停 SFE，对新的 IPv4 TCP 连接轮询，并给在线线路分别创建 50 Mbps CAKE 下载队列。UDP、已有连接沿用原选路。当前未做上传整形。设备公平性取决于 NAT 信息是否可见。出现异常先关闭均衡并查看 /var/run/campusnet-traffic/status。

早期五线版本在双核虚拟机上实测，20 个并发下载期间 WAN 下行约 230 Mbps，CPU 约 78%。两个公网目标的电脑端 ICMP 中位数从 33–36 ms 上升到 37–40 ms，P95 达 48–52 ms。采样为 44 秒，存在未响应，游戏服务器表现需单独测量。可用相同目标对照空闲、下载、上传和双向负载，记录 P95、抖动和未响应率。

## 回退与测试

删除前先在界面恢复默认认证路径，关闭均衡，在确认不影响业务后逐个移除不再使用的插件虚拟线路。停止并禁用 campusnet 服务，按需运行 opkg remove luci-app-campusnet。卸载软件包不会自动撤销所有网络变更或清除私有数据。升级回退时使用已保存的旧包和配套备份，先通过控制台核对差异。

~~~sh
python3 -B tests/traffic_test.py
python3 -B tests/slots_test.py
python3 -B tests/cleanup_test.py
python3 -B tests/runtime_test.py
node tests/suffix.cjs
node tests/limit.cjs
~~~

## 许可证

原创部分采用 [MIT](LICENSE)。jsdom、esbuild 及其依赖保留各自许可证，详见 portal/package-lock.json 和安装后的各依赖目录。重新分发构建产物时请附带所需的第三方声明。
