

#!/usr/bin/env python3
"""
=============================================================================
  计算机网络课程实习 — TCP 自定义协议服务端
  功能：接收客户端分段数据，逐段反转并返回；支持多客户端并发
  运行：python server.py <port>
  示例：python server.py 8888
=============================================================================
"""

import socket
import struct
import threading
import sys
import os
from datetime import datetime

# ======================== 报文类型常量 ========================
TYPE_INITIALIZATION  = 1   # Client→Server: 初始化（携带总块数 N）
TYPE_AGREE           = 2   # Server→Client: 确认应答
TYPE_REVERSE_REQUEST = 3   # Client→Server: 反转请求（携带数据块）
TYPE_REVERSE_ANSWER  = 4   # Server→Client: 反转应答（携带反转后数据）

# ======================== 全局日志锁 ========================
log_lock = threading.Lock()

def log_event(message: str):
    """线程安全地写入日志（带毫秒时间戳）"""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    with log_lock:
        with open("run_log.txt", "a", encoding="utf-8") as f:
            f.write(f"[{timestamp}] {message}\n")

def recv_exact(sock: socket.socket, n: int) -> bytes:
    """从 socket 精确接收 n 字节"""
    data = b''
    while len(data) < n:
        try:
            chunk = sock.recv(min(n - len(data), 4096))
        except Exception:
            raise ConnectionError("recv failed")
        if not chunk:
            raise ConnectionError("Connection closed by peer")
        data += chunk
    return data

def handle_client(conn: socket.socket, addr: tuple):
    """处理单个客户端连接（每个客户端一个线程）"""
    client_id = f"{addr[0]}:{addr[1]}"
    log_event(f"[SERVER] New connection from {client_id}")
    print(f"[SERVER] New connection from {client_id}")

    N = 0
    chunk_count = 0

    try:
        while True:
            # ----- 读取 2 字节报文类型 -----
            try:
                type_data = recv_exact(conn, 2)
            except ConnectionError:
                log_event(f"[SERVER] Client {client_id} disconnected")
                break

            msg_type = struct.unpack('!H', type_data)[0]

            # ============================================================
            # Type 1 — Initialization: 接收总块数 N，回复 agree
            # ============================================================
            if msg_type == TYPE_INITIALIZATION:
                n_data = recv_exact(conn, 4)
                N = struct.unpack('!I', n_data)[0]
                log_event(f"[SERVER] Received Initialization from {client_id}: N={N}")
                print(f"[SERVER] Initialization: N={N} blocks from {client_id}")

                # 回复 Type 2 (agree)
                agree_msg = struct.pack('!H', TYPE_AGREE)
                conn.sendall(agree_msg)
                log_event(f"[SERVER] Sent agree to {client_id}")

            # ============================================================
            # Type 3 — reverseRequest: 接收数据块，反转，回复 reverseAnswer
            # ============================================================
            elif msg_type == TYPE_REVERSE_REQUEST:
                # 读取 4 字节 Length
                len_data = recv_exact(conn, 4)
                data_len = struct.unpack('!I', len_data)[0]

                # 读取 Data（变长）
                data = recv_exact(conn, data_len)

                chunk_count += 1
                # ---- 执行反转 ----
                reversed_data = data[::-1]

                log_event(f"[SERVER] Rcvd reverseReq #{chunk_count} from {client_id}: len={data_len}")

                # 构造 Type 4 (reverseAnswer): Type(2) + Length(4) + reverseData
                answer  = struct.pack('!H', TYPE_REVERSE_ANSWER)
                answer += struct.pack('!I', len(reversed_data))
                answer += reversed_data
                conn.sendall(answer)
                log_event(f"[SERVER] Sent reverseAns #{chunk_count} to {client_id}: len={len(reversed_data)}")

                # 控制台简要输出
                try:
                    text = data.decode('ascii')
                    rev  = reversed_data.decode('ascii')
                    preview_text = (text[:40] + '...') if len(text) > 40 else text
                    preview_rev  = (rev[:40]  + '...') if len(rev)  > 40 else rev
                    print(f"[SERVER]   #{chunk_count}: \"{preview_text}\" -> \"{preview_rev}\"")
                except UnicodeDecodeError:
                    pass

            else:
                log_event(f"[SERVER] Unknown msg type {msg_type} from {client_id}")
                break

    except ConnectionError:
        log_event(f"[SERVER] Connection lost with {client_id}")
    except Exception as e:
        log_event(f"[SERVER] Error with {client_id}: {e}")
        print(f"[SERVER] Error with {client_id}: {e}")
    finally:
        conn.close()
        log_event(f"[SERVER] Connection closed: {client_id}")
        print(f"[SERVER] Connection closed: {client_id} (processed {chunk_count}/{N} chunks)")

# ======================== 主函数 ========================
def main():
    if len(sys.argv) != 2:
        print("Usage: python server.py <port>")
        print("Example: python server.py 8888")
        sys.exit(1)

    port = int(sys.argv[1])

    # 初始化日志文件（覆盖旧日志）
    with open("run_log.txt", "w", encoding="utf-8") as f:
        f.write(f"=== Server Log  |  Started at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} ===\n")
        f.write(f"=== Listening on port {port} ===\n\n")

    # 创建 TCP socket
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_sock.bind(('0.0.0.0', port))
    server_sock.listen(10)

    print(f"[SERVER] Listening on 0.0.0.0:{port} ...")
    print(f"[SERVER] Press Ctrl+C to stop.\n")
    log_event(f"[SERVER] Server started on port {port}")

    try:
        while True:
            conn, addr = server_sock.accept()
            t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
            t.start()
    except KeyboardInterrupt:
        print("\n[SERVER] Shutting down...")
        log_event("[SERVER] Server stopped by user")
    finally:
        server_sock.close()

if __name__ == "__main__":
    main()
