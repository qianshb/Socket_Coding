"""
udp_server.py -- 可靠UDP服务端

用法: python udp_server.py <port> [loss_rate]
  port      : 服务端监听端口号
  loss_rate : 模拟丢包率, 默认 0.2 (20%)
"""

import socket
import sys
import random
import time
from datetime import datetime
from udp_common import (
    Packet, HEADER_SIZE,
    FLAG_SYN, FLAG_ACK, FLAG_FIN, FLAG_DATA, FLAG_RST,
    STUDENT_ID_XOR_KEY,
    validate_student_id,
)


class ClientState:
    """单个客户端的状态信息"""
    def __init__(self):
        self.state = 'LISTEN'
        self.expected_seq = 0
        self.received_data = {}
        self.total_received = 0
        self.total_dropped = 0


class UDPServer:
    """可靠UDP服务端: 模拟TCP连接建立 + 累积确认 + 随机丢包 + 多客户端支持"""

    def __init__(self, port: int, loss_rate: float = 0.2):
        self.port = port
        self.loss_rate = loss_rate
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(('0.0.0.0', port))
        self.sock.settimeout(None)
        self.clients = {}  # key: addr tuple, value: ClientState
        self.log_f = open('run_log_server.txt', 'w', encoding='utf-8')
        self.global_received = 0
        self.global_dropped = 0

    def log(self, msg: str):
        ts = datetime.now().strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]
        line = f"[{ts}] {msg}"
        print(line)
        self.log_f.write(line + '\n')
        self.log_f.flush()

    def run(self):
        self.log("=" * 50)
        self.log(f"  可靠UDP服务端启动 port={self.port} loss={self.loss_rate*100:.0f}%")
        self.log("  支持多客户端连接")
        self.log("=" * 50)
        try:
            while True:
                try:
                    data, addr = self.sock.recvfrom(4096)
                except socket.timeout:
                    continue
                pkt = Packet.unpack(data)
                if pkt is None:
                    self.log(f"收到无法解析的数据包, 来自 {addr}")
                    continue
                self.log(f"RECV {pkt} 来自 {addr}")
                # 获取或创建客户端状态
                if addr not in self.clients:
                    self.clients[addr] = ClientState()
                client = self.clients[addr]
                if client.state == 'LISTEN':
                    self._handle_listen(pkt, addr, client)
                elif client.state == 'SYN_RCVD':
                    self._handle_syn_rcvd(pkt, addr, client)
                elif client.state == 'ESTABLISHED':
                    self._handle_established(pkt, addr, client)
        except KeyboardInterrupt:
            self.log("服务端被手动中断")
        finally:
            self.log(f"服务端关闭, 总收到{self.global_received}包, 总丢弃{self.global_dropped}包")
            self.log_f.close()
            self.sock.close()

    def _server_time(self) -> bytes:
        """获取服务端当前系统时间字符串 HH:MM:SS"""
        return datetime.now().strftime('%H:%M:%S').encode()

    def _handle_listen(self, pkt, addr, client):
        if pkt.is_syn() and not pkt.is_ack() and not pkt.is_fin():
            valid, decoded_id = validate_student_id(pkt.student_id)
            if valid:
                self.log(f"合法连接请求: StudentID解码={decoded_id} 来自{addr}")
                client.state = 'SYN_RCVD'
                server_seq = random.randint(1000, 9999)
                resp = Packet(
                    src_port=self.port, dst_port=addr[1],
                    seq_num=server_seq, ack_num=pkt.seq_num + 1,
                    flags=FLAG_SYN | FLAG_ACK, student_id=0,
                    payload=self._server_time()  # 携带服务端时间
                )
                self.sock.sendto(resp.pack(), addr)
                self.log(f"SEND {resp} -> {addr}")
            else:
                self.log(f"*** 拒绝连接: StudentID不合法 "
                         f"(收到=0x{pkt.student_id:04X}, 解码={decoded_id}) ***")
                rst = Packet(src_port=self.port, dst_port=addr[1],
                             seq_num=0, ack_num=0,
                             flags=FLAG_RST, student_id=0)
                self.sock.sendto(rst.pack(), addr)

    def _handle_syn_rcvd(self, pkt, addr, client):
        if pkt.is_ack() and not pkt.is_syn() and not pkt.is_data() and not pkt.is_fin():
            client.state = 'ESTABLISHED'
            client.expected_seq = 0  # 数据序号独立于握手序号, 从0开始
            self.log(f"连接建立(ESTABLISHED) 来自{addr}, expected_seq={client.expected_seq}")
        elif pkt.is_data():
            client.state = 'ESTABLISHED'
            client.expected_seq = 0
            self.log(f"连接建立(ESTABLISHED via DATA) 来自{addr}, expected_seq={client.expected_seq}")
            self._process_data(pkt, addr, client)

    def _handle_established(self, pkt, addr, client):
        if pkt.is_data() and not pkt.is_fin():
            self._process_data(pkt, addr, client)
        elif pkt.is_fin():
            self.log(f"RECV FIN seq={pkt.seq_num} 来自{addr}")
            fin_ack = Packet(
                src_port=self.port, dst_port=addr[1],
                seq_num=0, ack_num=pkt.seq_num + 1,
                flags=FLAG_FIN | FLAG_ACK, student_id=0,
                payload=self._server_time()
            )
            self.sock.sendto(fin_ack.pack(), addr)
            self.log(f"SEND {fin_ack} -> {addr}")
            self.log(f"连接正常终止 来自{addr}, 收到{client.total_received}包, 丢弃{client.total_dropped}包")
            # 重置客户端状态，允许重新连接
            client.state = 'LISTEN'
            client.expected_seq = 0
            client.received_data = {}
        elif pkt.is_rst():
            self.log(f"收到RST 来自{addr}, 连接重置")
            client.state = 'LISTEN'
            client.expected_seq = 0
            client.received_data = {}

    def _process_data(self, pkt, addr, client):
        if random.random() < self.loss_rate:
            client.total_dropped += 1
            self.global_dropped += 1
            self.log(f"!!! 模拟丢包: 丢弃seq={pkt.seq_num} len={pkt.data_length} "
                     f"(来自{addr}, 累计丢弃{client.total_dropped})")
            return
        if pkt.seq_num == client.expected_seq:
            client.received_data[pkt.seq_num] = pkt.payload
            client.total_received += 1
            self.global_received += 1
            client.expected_seq += 1
            self.log(f"OK 接收seq={pkt.seq_num} len={pkt.data_length} "
                     f"(来自{addr}, 累计{client.total_received}), next={client.expected_seq}")
        elif pkt.seq_num < client.expected_seq:
            self.log(f"DUP seq={pkt.seq_num} (expected={client.expected_seq}) 来自{addr}, 丢弃数据但回复ACK")
        else:
            self.log(f"OOO seq={pkt.seq_num} (expected={client.expected_seq}) 来自{addr}, 丢弃")
        ack = Packet(
            src_port=self.port, dst_port=addr[1],
            seq_num=0, ack_num=client.expected_seq,
            flags=FLAG_ACK, student_id=0,
            payload=self._server_time()  # 携带服务端时间
        )
        self.sock.sendto(ack.pack(), addr)
        self.log(f"SEND {ack} -> {addr}")


if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("用法: python udp_server.py <port> [loss_rate]")
        print("  port      : 监听端口")
        print("  loss_rate : 模拟丢包率 (0.0 ~ 1.0), 默认 0.2")
        sys.exit(1)
    port = int(sys.argv[1])
    loss_rate = float(sys.argv[2]) if len(sys.argv) >= 3 else 0.2
    loss_rate = max(0.0, min(1.0, loss_rate))
    server = UDPServer(port, loss_rate)
    server.run()
