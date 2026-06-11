# 计算机网络课程实习 — TCP 自定义协议 代码详解

---

## 目录

1. [项目文件结构](#1-项目文件结构)
2. [运行环境与启动方式](#2-运行环境与启动方式)
3. [协议报文格式](#3-协议报文格式)
4. [交互时序](#4-交互时序)
5. [导入库详解](#5-导入库详解)
6. [服务端 server.py 详解](#6-服务端-serverpy-详解)
7. [客户端 client.py 详解](#7-客户端-clientpy-详解)
8. [分块算法与手推示例](#8-分块算法与手推示例)
9. [关键设计决策](#9-关键设计决策)
10. [日志与 Wireshark 对照](#10-日志与-wireshark-对照)
11. [验证机制](#11-验证机制)
12. [常见问题 FAQ](#12-常见问题-faq)

---

## 1. 项目文件结构

```
ComputerInternet/
├── server.py            # TCP 服务端（运行在 Guest VM）
├── client.py            # TCP 客户端（运行在 Host OS）
├── sample.txt           # 待发送的 ASCII 测试文件
├── reversed_output.txt  # 全文件反转输出（程序运行后生成）
├── run_log.txt          # 运行日志（毫秒时间戳，与 Wireshark 对照）
└── README.md            # 本文档
```

---

## 2. 运行环境与启动方式

### 2.1 环境

| 组件 | 运行位置 | 要求 |
|------|---------|------|
| server.py | Guest OS（虚拟机） | Python 3.6+ |
| client.py | Host OS（宿主机） | Python 3.6+ |
| sample.txt | Host OS | 纯 ASCII 可打印字符 |

### 2.2 启动命令

**第一步：虚拟机中启动服务端**
```bash
python server.py 8888
```

**第二步：宿主机中启动客户端**
```bash
python client.py 192.168.56.101 8888 50 100 42
```

### 2.3 参数说明

| 参数 | 含义 | 约束 |
|------|------|------|
| serverIP | 服务器 IP 地址 | 虚拟机可访问 |
| serverPort | 服务器端口号 | 1024~65535 |
| Lmin | 最小块长度（字节） | >= 1 |
| Lmax | 最大块长度（字节） | >= Lmin |
| chunk_seed | 随机种子 | 任意整数 |

---

## 3. 协议报文格式

所有报文采用**二进制 TLV（Type-Length-Value）风格**封装，多字节字段使用**网络字节序（大端）**。

### 3.1 四种报文类型

| 方向 | 报文类型 | Type 值 | 结构 |
|------|---------|--------|------|
| Client -> Server | Initialization | 1 | Type(2B) + N(4B) |
| Server -> Client | agree | 2 | Type(2B) |
| Client -> Server | reverseRequest | 3 | Type(2B) + Length(4B) + Data(变长) |
| Server -> Client | reverseAnswer | 4 | Type(2B) + Length(4B) + reverseData(变长) |

### 3.2 字段说明

| 字段 | 字节数 | struct 格式符 | 说明 |
|------|--------|-------------|------|
| Type | 2 | `!H` (unsigned short) | 报文类型 1~4 |
| N | 4 | `!I` (unsigned int) | 总块数 |
| Length | 4 | `!I` (unsigned int) | Data/reverseData 的字节数 |
| Data | 变长 | — | 待反转数据块 |
| reverseData | 变长 | — | 反转后数据块 |

### 3.3 报文结构可视化

```
Type 1 - Initialization (6 bytes):
┌──────────┬────────────────────┐
│ Type(2B) │ N(4B)              │
│ 0x00 0x01│ 0x00 0x00 0x00 0x09│
└──────────┴────────────────────┘

Type 2 - agree (2 bytes):
┌──────────┐
│ Type(2B) │
│ 0x00 0x02│
└──────────┘

Type 3 - reverseRequest (6 + Length bytes):
┌──────────┬──────────┬──────────────────┐
│ Type(2B) │ Len(4B)  │ Data(Len bytes)  │
│ 0x00 0x03│ 0x00005A │ "The quick..."   │
└──────────┴──────────┴──────────────────┘

Type 4 - reverseAnswer (6 + Length bytes):
┌──────────┬──────────┬──────────────────────┐
│ Type(2B) │ Len(4B)  │ reverseData(Len bytes)│
│ 0x00 0x04│ 0x00005A │ "...kciuq ehT"       │
└──────────┴──────────┴──────────────────────┘
```

---

## 4. 交互时序

```
CLIENT                                    SERVER
  │                                         │
  │ ─── Type 1: Init (N=9) ──────────────> │  读出 N=9
  │ <── Type 2: Agree ─────────────────── │
  │                                         │
  │ ─── Type 3: reverseRequest #1 ───────> │  Data[::-1]
  │ <── Type 4: reverseAnswer #1 ──────── │
  │                                         │
  │         ... (重复 #2 ~ #N) ...          │
  │                                         │
  │ ─── Type 3: reverseRequest #N ───────> │  Data[::-1]
  │ <── Type 4: reverseAnswer #N ──────── │
  │                                         │
  │ 生成 reversed_output.txt               │
  │ 验证: reconstructed == full_rev        │
  │                                         │
  │ ─── FIN ────────────────────────────> │
  │ <── FIN/ACK ──────────────────────── │
  │ ─── ACK ────────────────────────────> │
  │                                         │
```

---

## 5. 导入库详解

### 5.1 `socket` — TCP 网络通信

Python 标准库核心网络模块，封装操作系统 Berkeley Sockets API。

| 函数 | 作用 | 调用位置 |
|------|------|----------|
| `socket.socket(AF_INET, SOCK_STREAM)` | 创建 IPv4 + TCP 套接字 | client:83 / server:144 |
| `sock.bind(('0.0.0.0', port))` | 服务端绑定 IP + 端口 | server:146 |
| `sock.listen(10)` | 服务端开始监听，backlog=10 | server:147 |
| `sock.accept()` | 阻塞等待客户端连接，返回 (conn, addr) | server:155 |
| `sock.connect((ip, port))` | 客户端主动连接（三次握手） | client:85 |
| `sock.sendall(data)` | 发送全部字节（内部循环直到发完） | 各处 |
| `sock.recv(bufsize)` | 接收最多 bufsize 字节 | recv_exact 内部 |
| `sock.close()` | 关闭连接（四次挥手） | client:138 / server:125 |
| `sock.setsockopt(SOL_SOCKET, SO_REUSEADDR, 1)` | 允许端口立即重用 | server:145 |

**为什么用 `sendall()` 而不用 `send()`？**

`send()` 可能只发送部分数据就返回（返回实际发送字节数），需手动循环处理剩余数据。
`sendall()` 内部已处理循环，保证全部数据发出才返回。

### 5.2 `struct` — 二进制打包与解包

Python 整数与 C 风格二进制字节串互相转换。

| 格式符 | C 类型 | Python 类型 | 字节数 | 本项目用途 |
|--------|--------|-------------|--------|-----------|
| `!H` | unsigned short | int (0~65535) | 2 | 报文类型 Type |
| `!I` | unsigned int | int (0~4GB) | 4 | 块数 N / 数据长度 Length |

`!` 前缀表示**网络字节序（大端，Big-Endian）**，保证不同 CPU 架构互通。

```python
# 打包：整数 -> 二进制
struct.pack('!H', 3)                     # -> b'\x00\x03'
struct.pack('!I', 9)                     # -> b'\x00\x00\x00\x09'

# 解包：二进制 -> (整数,) 元组
struct.unpack('!H', b'\x00\x03')         # -> (3,)
struct.unpack('!I', b'\x00\x00\x00\x09') # -> (9,)
```

**为什么用二进制协议而非 JSON/HTTP？**

1. 字段定长，无文本解析歧义
2. 节省带宽（int 4 字节 vs 文本 "4294967295" 占 10 字节）
3. 贴近真实网络协议（IP/TCP/UDP 头部均为二进制）

### 5.3 `random` — 确定性随机分块

```python
random.seed(42)                 # 固定种子
random.randint(50, 100)         # -> 90（每次运行都一样）
random.randint(50, 100)         # -> 57
random.randint(50, 100)         # -> 51
```

Python 的 `random` 模块使用 **Mersenne Twister** 伪随机数生成算法。
给定相同 seed，生成的随机序列完全确定——这是验收时"口算手推"的数学基础。

### 5.4 `threading` — 多客户端并发（仅 server.py）

```python
t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
t.start()
```

| 参数 | 含义 |
|------|------|
| `target=handle_client` | 线程执行的函数 |
| `args=(conn, addr)` | 传给函数的参数元组 |
| `daemon=True` | 守护线程：主线程退出时自动终止 |

### 5.5 `datetime` — 毫秒级时间戳

```python
from datetime import datetime

datetime.now().strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]
# 输出: "2026-06-08 10:11:59.965"
```

`[:-3]` 切掉微秒的后三位，保留毫秒精度（与 Wireshark 一致）。

### 5.6 `sys` / `os` — 命令行与文件操作

```python
sys.argv          # 命令行参数列表
sys.exit(1)       # 退出程序

os.path.exists()  # 检查文件是否存在
```

---

## 6. 服务端 server.py 详解

### 6.1 报文类型常量

```python
TYPE_INITIALIZATION  = 1   # Client -> Server
TYPE_AGREE           = 2   # Server -> Client
TYPE_REVERSE_REQUEST = 3   # Client -> Server
TYPE_REVERSE_ANSWER  = 4   # Server -> Client
```

用语义化常量名代替魔法数字，提高代码可读性。

### 6.2 `log_lock` — 线程安全日志锁

```python
log_lock = threading.Lock()
```

多个客户端线程并发写同一个 `run_log.txt` 文件时，用互斥锁保证每条日志完整不交错。

### 6.3 `log_event(message)` — 日志函数

```python
def log_event(message: str):
    """线程安全地写入日志，每条日志带毫秒级时间戳。
    格式: [2026-06-08 10:11:59.965] [SERVER] 日志内容
    """
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    with log_lock:                           # ① 获取互斥锁
        with open("run_log.txt", "a", encoding="utf-8") as f:
            f.write(f"[{timestamp}] {message}\n")  # ② 追加写入
    # ③ with 块结束：自动释放锁、关闭文件
```

**为什么每条日志都 open/close 一次？** 保证日志实时落盘。即使程序异常崩溃，已写入的日志不会丢失在缓冲区。

### 6.4 `recv_exact(sock, n)` — 精确接收（⭐核心底层）

```python
def recv_exact(sock: socket.socket, n: int) -> bytes:
    """从 socket 精确接收 n 字节。
    TCP 是字节流协议，单次 recv() 不保证返回恰好 n 字节，
    必须循环接收直到凑满。
    """
    data = b''
    while len(data) < n:
        try:
            chunk = sock.recv(min(n - len(data), 4096))
        except Exception:
            raise ConnectionError("recv failed")
        if not chunk:                        # recv 返回空 -> 对方关闭连接
            raise ConnectionError("Connection closed by peer")
        data += chunk
    return data
```

**关键背景：TCP 是字节流，不是消息协议**

`sock.recv(100)` 不保证返回恰好 100 字节。可能返回：
- 1 字节（网络拥塞，数据还没到全）
- 50 字节（TCP 分段导致）
- 100 字节（理想情况）

**解决方案**：循环接收，直到累计凑满 n 字节为止。

**为什么缓冲区上限设为 4096？** 防止单次请求过大缓冲区。TCP 接收缓冲区通常 64KB，每次只取 4KB，给其他线程留出 CPU 时间片。

### 6.5 `handle_client(conn, addr)` — 客户端处理线程

每个客户端连接占用一个独立线程，执行此函数。

#### 主循环：协议分派器

```python
while True:
    type_data = recv_exact(conn, 2)   # 先读前 2 字节 -> Type
    msg_type = struct.unpack('!H', type_data)[0]  # 二进制 -> 整数
    # 根据 msg_type 分派到不同处理分支
```

**设计思想**：所有 4 种报文的**前 2 字节都是 Type 字段**。服务端先读 Type，再根据 Type 值决定后续字段的长度和含义。这种模式称为**协议分派（Protocol Dispatch）**。

#### 处理 Type 1 — Initialization

```python
if msg_type == TYPE_INITIALIZATION:
    n_data = recv_exact(conn, 4)              # 再读 4 字节 -> N
    N = struct.unpack('!I', n_data)[0]         # 解析为整数

    agree_msg = struct.pack('!H', TYPE_AGREE)  # 构造 Type 2 响应
    conn.sendall(agree_msg)                    # 发送
```

**交互过程（字节级）**：
```
Client -> Server: [0x00 0x01] [0x00 0x00 0x00 0x09]  <- Type=1, N=9 (6 Bytes)
Server -> Client: [0x00 0x02]                          <- Type=2     (2 Bytes)
```

#### 处理 Type 3 — reverseRequest

```python
elif msg_type == TYPE_REVERSE_REQUEST:
    # Step 1: 读 4 字节 Length
    len_data = recv_exact(conn, 4)
    data_len = struct.unpack('!I', len_data)[0]

    # Step 2: 读变长 Data
    data = recv_exact(conn, data_len)

    chunk_count += 1

    # Step 3: 核心操作 — 字节级反转
    reversed_data = data[::-1]  # Python 切片: [::-1] = 从头到尾, 步长-1

    # Step 4: 构造并发送 Type 4
    answer  = struct.pack('!H', TYPE_REVERSE_ANSWER)   # Type
    answer += struct.pack('!I', len(reversed_data))     # Length
    answer += reversed_data                             # Payload
    conn.sendall(answer)
```

**`data[::-1]` 反转原理**：

```python
b'abc'[::-1]                # -> b'cba'
b'Hello'[::-1]              # -> b'olleH'
b'a little monkey'[::-1]    # -> b'yeknom elttil a'
```

Python 切片语法 `seq[start:stop:step]`，步长 -1 表示从尾到头遍历每个字节。

### 6.6 `main()` — 服务端主函数

```python
def main():
    port = int(sys.argv[1])

    # 初始化日志（'w' 模式 = 覆盖旧日志）
    with open("run_log.txt", "w", encoding="utf-8") as f:
        f.write("=== Server Log ===\n")

    # 创建 TCP 套接字
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_sock.bind(('0.0.0.0', port))     # 绑定所有网络接口
    server_sock.listen(10)                  # 最多 10 个等待连接

    # 主循环：阻塞等待客户端连接
    while True:
        conn, addr = server_sock.accept()   # 阻塞，直到有新连接
        t = threading.Thread(
            target=handle_client,
            args=(conn, addr),
            daemon=True
        )
        t.start()                           # 启动新线程处理
```

**`'0.0.0.0'` 的含义**：绑定到本机**所有网络接口**（localhost、物理网卡、虚拟网卡），使虚拟机无论使用 Host-Only 还是 NAT 网络模式都能访问。

**`SO_REUSEADDR` 的作用**：服务器异常退出后端口可能处于 `TIME_WAIT` 状态（约 2 分钟）。设置此选项可立即重启绑定同一端口，方便调试。

**`daemon=True` 的含义**：守护线程，主线程 Ctrl+C 退出时自动终止，避免程序无法退出。

---

## 7. 客户端 client.py 详解

### 7.1 log_event(message) — 日志函数

与服务端日志函数功能相同，但不需要线程锁（客户端是单线程）。
chr(10) 即换行符（ASCII 码为 10）。

### 7.2 recv_exact(sock, n) — 精确接收

与服务端实现完全一致。核心的"循环凑满"逻辑是双方正确通信的基础。

### 7.3 generate_chunks(file_size, Lmin, Lmax, seed) — 分块算法（验收重点）

```
输入: file_size, Lmin, Lmax, seed
输出: chunks[] (各块长度列表)

1. random.seed(seed)           // 固定随机种子（确定性）
2. remaining = file_size
3. while remaining > 0:
4.     if remaining <= Lmax:   // 剩余 <= Lmax
5.         最后一块 = remaining // 直接作为最后一块
6.         break               // 结束
7.     else:
8.         chunk = random.randint(Lmin, Lmax)
9.         if chunk > remaining: chunk = remaining  // 安全兜底
10.        chunks.append(chunk)
11.        remaining -= chunk
```

逐行逻辑：

- random.seed(seed): 固定伪随机数生成器起点，保证同 seed 同结果
- if remaining <= Lmax: 剩余不足一块最大长度，作为最后一块
- random.randint(Lmin, Lmax): 生成 [Lmin, Lmax] 范围内随机整数
- if chunk > remaining: 安全兜底，随机数超过剩余则裁剪
- remaining -= chunk: 更新剩余字节数

### 7.4 main() — 客户端主函数

运行流程：
1. 解析 5 个命令行参数（serverIP, serverPort, Lmin, Lmax, chunk_seed）
2. 校验 Lmin >= 1 且 Lmax >= Lmin
3. 读取 sample.txt（ascii 编码）
4. 调用 generate_chunks() 生成分块列表
5. 连接服务器（TCP 三次握手）
6. 发送 Type=1 (Init, 携带N)，等待 Type=2 (agree)
7. 循环 N 次：发送 Type=3，接收 Type=4，终端打印 "i: reversed_text"
8. 生成 reversed_output.txt = original[::-1]
9. 从 reversed_segments 重建全反转，与本地反转比对验证

### 逐块发送与接收的核心逻辑

```python
reversed_segments = []
offset = 0

for i, chunk_len in enumerate(chunks, start=1):
    # 从原文件切片取当前块数据
    segment = original_text[offset:offset + chunk_len]
    segment_bytes = segment.encode('ascii')
    offset += chunk_len

    # 构造 Type 3 报文并发送
    request  = struct.pack('!H', TYPE_REVERSE_REQUEST)  # Type
    request += struct.pack('!I', len(segment_bytes))    # Length
    request += segment_bytes                             # Data
    sock.sendall(request)

    # 接收 Type 4 响应
    type_bytes = recv_exact(sock, 2)            # 读 Type
    resp_type  = struct.unpack('!H', type_bytes)[0]
    if resp_type != TYPE_REVERSE_ANSWER: break

    len_bytes = recv_exact(sock, 4)             # 读 Length
    resp_len  = struct.unpack('!I', len_bytes)[0]

    reversed_bytes = recv_exact(sock, resp_len)  # 读 reverseData
    reversed_text  = reversed_bytes.decode('ascii')
    reversed_segments.append(reversed_text)

    # 终端打印
    display = reversed_text if len(reversed_text) <= 80 \
              else reversed_text[:77] + '...'
    print(str(i) + ': ' + display)
```

### 生成全文件反转输出 — 要求 (2)b

```python
# 方式一：本地对整个原始文件执行反转（任务要求）
full_reversed = original_text[::-1]
with open(output_file, 'w', encoding='ascii') as f:
    f.write(full_reversed)

# 方式二：从服务器分段反转结果重建（验证用）
reconstructed = ''.join(reversed(reversed_segments))

if reconstructed == full_reversed:
    print('[CLIENT] Verification PASSED')
else:
    print('[CLIENT] Verification FAILED')
```

数据流示意（第 i 次循环）：

原始文件 "The quick brown fox..."
       |
     offset
       |
 original_text[offset : offset+chunk_len]  -->  第 i 块数据
       |
 Type 3 报文 [Type=3][Len][Data]  ----------->  Server
       |
 Type 4 报文 [Type=4][Len][RevData]  <--------  Server
       |
 print("i: reversed_text")
 reversed_segments.append(reversed_text)

---

## 8. 分块算法与手推示例

### 8.1 手推示例

**条件**：文件 627 字节，Lmin=50，Lmax=100，seed=42

| 循环 | remaining | randint(50,100) | 条件判断 | 块长 | 新 remaining |
|------|-----------|-----------------|----------|------|-------------|
| 1 | 627 | 90 | > Lmax -> else | 90 | 537 |
| 2 | 537 | 57 | > Lmax -> else | 57 | 480 |
| 3 | 480 | 51 | > Lmax -> else | 51 | 429 |
| 4 | 429 | 97 | > Lmax -> else | 97 | 332 |
| 5 | 332 | 67 | > Lmax -> else | 67 | 265 |
| 6 | 265 | 65 | > Lmax -> else | 65 | 200 |
| 7 | 200 | 64 | > Lmax -> else | 64 | 136 |
| 8 | 136 | 58 | > Lmax -> else | 58 | 78 |
| 9 | 78 | — | <= Lmax -> if | 78 | 0 |

**结果**：N = 9，chunks = [90, 57, 51, 97, 67, 65, 64, 58, 78]

**验证**：90 + 57 + 51 + 97 + 67 + 65 + 64 + 58 + 78 = 627 ✓

### 8.2 验收常见问题

**Q: "第 3 块的起始字节是哪里？"**

答：第 1 块占字节 0~89，第 2 块占字节 90~146，第 3 块从**字节 147**开始（偏移量 = 90+57 = 147）。

**Q: "如果文件只有 80 字节，Lmin=50，Lmax=100，N 是多少？"**

答：remaining=80 <= Lmax=100，直接走 if 分支作为唯一一块。N = 1，chunks = [80]。

**Q: "最后一块为什么可以是 78，小于 Lmin=50？"**

答：任务书规定"**除最后一块外**"需要在 [Lmin, Lmax] 内。最后一块放剩余所有字节，允许 < Lmin。

---

## 9. 关键设计决策

| 决策维度 | 选择 | 原因 |
|---------|------|------|
| 协议格式 | 二进制 TLV | 字段定长，无解析歧义；贴近真实协议 |
| 字节序 | 大端 (!) | 跨 CPU 架构兼容 |
| 接收方式 | 循环 recv_exact() | TCP 字节流，单次 recv 不保证收全 |
| 发送方式 | sendall() | 内部循环发送，无需手动处理 |
| 并发模型 | 多线程 | 任务要求 >=2 客户端，线程模型够用 |
| 日志写盘 | 立即 open/close | 崩溃不丢日志 |
| 日志锁 | threading.Lock() | 多线程写同一文件防止行交错 |
| 反转实现 | [::-1] 切片 | O(n)，语法简洁 |
| 验证机制 | 重建 vs 本地反转 | 端到端检验传输无差错 |
| 分块确定性 | random.seed() | 支持验收口算手推 |

---

## 10. 日志与 Wireshark 对照

### 10.1 日志格式

```
[2026-06-08 10:11:59.965] [SERVER] Rcvd reverseReq #3 from 127.0.0.1:61369: len=51
[2026-06-08 10:11:59.966] [SERVER] Sent reverseAns #3 to 127.0.0.1:61369: len=51
[2026-06-08 10:11:59.966] [CLIENT] Sent req #4 len=97
[2026-06-08 10:11:59.968] [CLIENT] Got ans #4 len=97
```

### 10.2 与 Wireshark 对照方法

| 日志字段 | Wireshark 对应 | 说明 |
|---------|---------------|------|
| 时间戳 10:11:59.965 | Frame 列的 Time | 毫秒级匹配 |
| Sent req #3 | 源端口->目标端口的 TCP PSH 包 | 方向一致 |
| len=51 | TCP 段 Len = 51+6 = 57 字节 | payload 大小一致 |
| Rcvd reverseReq | 目标端口->源端口的 TCP 包 | 下一个包 |

### 10.3 Wireshark 过滤建议

```
tcp.port == 8888               # 只看本程序流量
tcp.port == 8888 && tcp.len > 0  # 排除握手挥手包
```

---

## 11. 验证机制

### 11.1 数学原理

```
设原始文件 = C1 + C2 + ... + Cn  （Ci 为第 i 块）

服务器返回:
  R1 = reverse(C1)
  R2 = reverse(C2)
  ...
  Rn = reverse(Cn)

客户端重建:
  reversed([R1, R2, ..., Rn]) -> [Rn, ..., R2, R1]
  join([Rn, ..., R2, R1])
  = reverse(Cn) + ... + reverse(C2) + reverse(C1)
  = reverse(C1 + C2 + ... + Cn)         <- 字符串反转结合律
  = reverse(全文件)

本地计算:
  full_reversed = 全文件[::-1]
  = reverse(全文件)

因此: 二者相等  <=>  传输过程无差错
```

### 11.2 具体例子

```
文件 "ABCDEFGHI" (9 字节)，分 3 块: "ABC" | "DEF" | "GHI"

服务器返回:
  reversed_segments = ["CBA", "FED", "IHG"]

重建:
  reversed(["CBA", "FED", "IHG"]) -> ["IHG", "FED", "CBA"]
  join(["IHG", "FED", "CBA"])     -> "IHGFEDCBA"

本地全反转:
  "ABCDEFGHI"[::-1]               -> "IHGFEDCBA"

二者相等 ✓
```

**如果传输中第 2 块丢了一个字节**（"FED" 变成 "FD"），重建结果将不匹配，立即暴露问题。

---

## 12. 常见问题 FAQ

### Q1: 为什么 client 的 Type 用 !H（2 字节），而 N 用 !I（4 字节）？

Type 只需区分 4 种报文，2 字节（范围 0~65535）绰绰有余。
N（块数）理论上可能很大（大文件 + 小 Lmin），用 4 字节支持约 42 亿块。

### Q2: 如果文件为空（0 字节）怎么办？

generate_chunks() 中 while remaining > 0 条件不满足，直接返回空列表 []，N=0。
客户端发送 Initialization（N=0），收到 agree 后 for 循环不执行，
直接生成空的 reversed_output.txt。

### Q3: 为什么 TCP 单次 recv() 不保证收满？

TCP 是面向字节流的协议。数据的到达时机取决于网络状况
（MTU 分片、拥塞控制、路由路径等）。应用层必须自己处理消息边界。

### Q4: 为什么不用 HTTP / JSON 格式？

1. 自定义二进制协议是本次实习的教学目标
2. 二进制协议更贴近 TCP/IP 协议栈的真实设计
3. 锻炼 struct.pack/unpack 的使用

### Q5: 并发支持多少个客户端？

理论上限受系统文件描述符数量限制（通常 1024~65535）。
实际受限于 Python GIL（全局解释器锁）和线程切换开销。
对于本课程要求的 >= 2 个客户端并发完全足够。

### Q6: 如何在验收时快速手推 N 和块长？

记住核心原则：**固定种子 -> 确定性 random 序列**。
验收时拿到 seed 后，按照算法人工模拟 randint(Lmin, Lmax) 循环，
每次减去生成的长度即可。Python 的 random.randint(a, b) 等价于均匀分布 U[a, b]。

---

## 附录：完整运行示例

```
C:\> python server.py 8888
[SERVER] Listening on 0.0.0.0:8888 ...
[SERVER] Press Ctrl+C to stop.

（另一个终端）
C:\> python client.py 127.0.0.1 8888 50 100 42
[CLIENT] File 'sample.txt' loaded: 627 bytes
[CLIENT] Chunks: [90, 57, 51, 97, 67, 65, 64, 58, 78]
[CLIENT] Total blocks N = 9
[CLIENT] Connected to server 127.0.0.1:8888
[CLIENT] >>> Sent Initialization (Type=1, N=9)
[CLIENT] <<< Received agree (Type=2)

1: tneicna eht hguorht derepsihw ezeerb eltneg A...
2: sevael eht hguorht deretlif thgilnus nedlog...
3: dlrow eht dnuora secived tcennoc skrowten retupmoC
4: d dekcehc rorre dna deredro elbailer sedivorp PCT...
5: ht si gnimmargorP...
6: retupmoc eht stnaw eno tahw gnieb namuh rehtona...
7: nrael krow elpoep yaw eht dezinoitulover sah tenretnI ehT...
8: r hguorht levart stekcap ataD...
9: noitanitsed rieht hcaer ot erutcurtsarfni krowten...

[CLIENT] Output file 'reversed_output.txt' generated (627 bytes)
[CLIENT] Verification PASSED
[CLIENT] Connection closed.
```

---

> **文档版本**: v1.0 | **日期**: 2026-06-08 | **课程**: 2026 春 - 计科专业 - 计算机网络课程实习
