"""
udp_client.py -- 可靠UDP客户端

用法: python udp_client.py <serverIP> <serverPort> <studentID> [num_packets] [--fixed-size]
  serverIP     : 服务端IP地址
  serverPort   : 服务端端口号
  studentID    : 学号后4位数字 (如 1234)
  num_packets  : 数据包总数, 默认 30
  --fixed-size : 可选, 固定80字节载荷 (默认随机40-80)

示例: python udp_client.py 192.168.1.100 8888 1234 30
"""

import socket
import sys
import random
import time
import os
from datetime import datetime
from udp_common import (
    Packet, HEADER_SIZE,
    FLAG_SYN, FLAG_ACK, FLAG_FIN, FLAG_DATA, FLAG_RST,
    MAX_WINDOW_BYTES, MIN_PAYLOAD, MAX_PAYLOAD, DEFAULT_TIMEOUT,
    compute_student_id, validate_student_id,
)


class UDPClient:
    """可靠UDP客户端: 三次握手 + GBN滑动窗口 + 自适应超时 + 丢包统计"""

    def __init__(self, server_ip: str, server_port: int,
                 student_id_last4: int, num_packets: int = 30,
                 fixed_size: bool = False):
        self.server_addr = (server_ip, server_port)
        self.num_packets = num_packets
        self.fixed_size = fixed_size

        # 计算 StudentID 字段
        self.encoded_student_id = compute_student_id(student_id_last4)
        self.decoded_display = student_id_last4

        # UDP socket
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # 绑定到随机端口
        self.sock.bind(('', 0))
        self.local_port = self.sock.getsockname()[1]

        # 日志
        self.log_f = open('run_log.txt', 'w', encoding='utf-8')

        # 数据包
        self.packets = []      # [{seq, payload, start, end, size}, ...]
        self._generate_packets()

        # GBN 窗口状态
        self.base = 0                          # 最旧未确认序号
        self.next_seq = 0                      # 下一个待发送序号
        self.window_bytes = 0                  # 窗口中字节数
        self.send_times = {}                   # seq -> 首次发送时间戳
        self.retransmitted = set()             # 被重传过的 seq
        self.acked = [False] * num_packets     # 每个包是否已确认

        # 定时器
        self.timeout = DEFAULT_TIMEOUT         # 当前超时值 (秒)
        self.timer_start = None                # 定时器启动时间

        # 统计
        self.total_sent = 0                    # 总发送次数(含重传)
        self.rtt_samples = []                  # RTT 样本列表 (ms)
        self.server_times = []                 # 服务端系统时间

    # ==================== 日志 ====================
    def log(self, msg: str):
        ts = datetime.now().strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]
        line = f"[{ts}] {msg}"
        print(line)
        self.log_f.write(line + '\n')
        self.log_f.flush()

    # ==================== 生成数据包 ====================
    def _generate_packets(self):
        """预生成所有数据包的载荷及字节范围"""
        byte_offset = 0
        for i in range(self.num_packets):
            if self.fixed_size:
                size = MAX_PAYLOAD
            else:
                size = random.randint(MIN_PAYLOAD, MAX_PAYLOAD)
            payload = os.urandom(size)
            self.packets.append({
                'seq': i,
                'payload': payload,
                'start': byte_offset,
                'end': byte_offset + size - 1,
                'size': size,
            })
            byte_offset += size
        self.total_data_bytes = byte_offset

    # ==================== 发送/接收 ====================
    def _send_pkt(self, pkt: Packet):
        """发送一个报文并记录日志"""
        self.sock.sendto(pkt.pack(), self.server_addr)
        self.total_sent += 1
        if pkt.is_data():
            info = self.packets[pkt.seq_num]
            self.log(f"SEND 第{pkt.seq_num}个(第{info['start']}~{info['end']}字节) "
                     f"client端已经发送 [len={info['size']}]")
        else:
            self.log(f"SEND {pkt} -> {self.server_addr}")

    def _recv_pkt(self, timeout: float):
        """接收一个报文, 超时返回 None"""
        try:
            self.sock.settimeout(timeout)
            data, addr = self.sock.recvfrom(4096)
            pkt = Packet.unpack(data)
            if pkt:
                self.log(f"RECV {pkt} 来自 {addr}")
            return pkt
        except socket.timeout:
            return None

    # ==================== 三次握手 ====================
    def _handshake(self) -> bool:
        """三次握手建立连接, 返回是否成功"""
        self.log("=" * 50)
        self.log(f"  开始三次握手, 目标 {self.server_addr}")
        self.log(f"  StudentID 后4位={self.decoded_display}, "
                 f"编码后=0x{self.encoded_student_id:04X}")
        self.log("=" * 50)

        max_retries = 5
        for attempt in range(max_retries):
            # --- 第一次: 发送 SYN ---
            syn = Packet(
                src_port=self.local_port,
                dst_port=self.server_addr[1],
                seq_num=random.randint(1000, 9999),
                ack_num=0,
                flags=FLAG_SYN,
                student_id=self.encoded_student_id,
            )
            self._send_pkt(syn)
            self.log(f"第1次握手: 发送 SYN seq={syn.seq_num}")

            # --- 第二次: 等待 SYN+ACK ---
            pkt = self._recv_pkt(timeout=2.0)
            if pkt is None:
                self.log(f"等待SYN+ACK超时 (第{attempt+1}次尝试)")
                continue

            if pkt.is_rst():
                self.log("收到RST, 连接被拒绝 (StudentID验证失败)")
                return False

            if pkt.is_syn() and pkt.is_ack():
                srv_time = pkt.payload.decode() if pkt.payload else '??:??:??'
                self.log(f"第2次握手: 收到 SYN+ACK seq={pkt.seq_num} ack={pkt.ack_num}, "
                         f"服务端时间={srv_time}")
                server_seq = pkt.seq_num

                # --- 第三次: 发送 ACK ---
                ack = Packet(
                    src_port=self.local_port,
                    dst_port=self.server_addr[1],
                    seq_num=pkt.ack_num,
                    ack_num=server_seq + 1,
                    flags=FLAG_ACK,
                    student_id=0,
                )
                self._send_pkt(ack)
                self.log(f"第3次握手: 发送 ACK seq={ack.seq_num} ack={ack.ack_num}")
                self.log("三次握手完成, 连接建立!")
                return True
            else:
                self.log(f"收到非预期的报文: {pkt}")

        self.log("三次握手失败: 超过最大重试次数")
        return False

    # ==================== GBN 数据发送 ====================
    def _can_send(self) -> bool:
        """检查窗口是否还有空间"""
        if self.next_seq >= self.num_packets:
            return False
        next_size = self.packets[self.next_seq]['size']
        return (self.window_bytes + next_size) <= MAX_WINDOW_BYTES

    def _send_window_packets(self):
        """发送窗口内所有可发送的数据包"""
        while self._can_send():
            seq = self.next_seq
            info = self.packets[seq]
            pkt = Packet(
                src_port=self.local_port,
                dst_port=self.server_addr[1],
                seq_num=seq,
                ack_num=0,
                flags=FLAG_DATA,
                student_id=0,
                payload=info['payload'],
            )
            # 记录首次发送时间
            if seq not in self.send_times:
                self.send_times[seq] = time.time()
            self._send_pkt(pkt)
            self.window_bytes += info['size']
            self.next_seq += 1

            # 启动定时器 (如果是窗口第一个包)
            if self.base == seq:
                self.timer_start = time.time()
                self.log(f"[定时器启动] base={self.base}, timeout={self.timeout*1000:.1f}ms")

    def _handle_ack(self, ack_num: int, srv_time: str = ''):
        """处理累积ACK, 滑动窗口, 计算RTT"""
        if ack_num <= self.base:
            self.log(f"收到重复/旧ACK={ack_num}, base={self.base}, 忽略")
            return

        self.log(f"累积ACK: base {self.base} -> {ack_num}, 服务端时间={srv_time}")
        now = time.time()

        for seq in range(self.base, ack_num):
            if not self.acked[seq]:
                self.acked[seq] = True
                if seq not in self.retransmitted and seq in self.send_times:
                    rtt_ms = (now - self.send_times[seq]) * 1000.0
                    self.rtt_samples.append(rtt_ms)
                    info = self.packets[seq]
                    self.log(f"第{seq}个(第{info['start']}~{info['end']}字节) "
                             f"server端已经收到, RTT是{rtt_ms:.3f}ms")
                self.window_bytes -= self.packets[seq]['size']

        self.base = ack_num

        if self.base < self.next_seq:
            self.timer_start = time.time()
            self._update_timeout()
            self.log(f"[定时器重启] base={self.base}, timeout={self.timeout*1000:.1f}ms")
        else:
            self.timer_start = None

    def _update_timeout(self):
        """自适应超时: 取RTT均值的5倍, 限制在100ms~2000ms"""
        if len(self.rtt_samples) == 0:
            return
        avg_rtt = sum(self.rtt_samples) / len(self.rtt_samples)
        self.timeout = max(0.1, min(2.0, avg_rtt * 5.0 / 1000.0))

    def _retransmit(self):
        """超时重传: 重传窗口中所有未确认的包"""
        self.log(f"!!! 超时! 重传窗口 [base={self.base}, next_seq={self.next_seq})")
        for seq in range(self.base, self.next_seq):
            info = self.packets[seq]
            pkt = Packet(
                src_port=self.local_port,
                dst_port=self.server_addr[1],
                seq_num=seq,
                ack_num=0,
                flags=FLAG_DATA,
                student_id=0,
                payload=info['payload'],
            )
            self._send_pkt(pkt)
            self.retransmitted.add(seq)
            self.log(f"重传第{seq}个(第{info['start']}~{info['end']}字节)数据包")
        # 重启定时器, 指数退避
        self.timer_start = time.time()
        self.timeout = min(5.0, self.timeout * 2)
        self.log(f"[定时器重启-退避] timeout={self.timeout*1000:.1f}ms")

    # ==================== 数据传送主循环 ====================
    def _transfer(self):
        """GBN 滑动窗口数据传送"""
        self.log("=" * 50)
        self.log(f"  开始数据传输, 共{self.num_packets}个数据包")
        self.log(f"  窗口大小={MAX_WINDOW_BYTES}字节, "
                 f"载荷范围={MIN_PAYLOAD}~{MAX_PAYLOAD}字节")
        self.log(f"  初始超时={self.timeout*1000:.0f}ms")
        self.log("=" * 50)

        # 初始发送窗口
        self._send_window_packets()

        while self.base < self.num_packets:
            # 计算剩余超时时间
            if self.timer_start is not None:
                remaining = self.timeout - (time.time() - self.timer_start)
                if remaining <= 0:
                    self._retransmit()
                    self._send_window_packets()
                    continue
            else:
                remaining = self.timeout

            # 等待 ACK
            pkt = self._recv_pkt(timeout=max(0.001, remaining))

            if pkt is None:
                # 超时
                self._retransmit()
                self._send_window_packets()
                continue

            if pkt.is_ack() and not pkt.is_syn() and not pkt.is_fin():
                srv_time = pkt.payload.decode() if pkt.payload else ''
                self._handle_ack(pkt.ack_num, srv_time)
                self._send_window_packets()
            elif pkt.is_rst():
                self.log("收到RST, 连接异常终止")
                return False
            else:
                self.log(f"数据传输阶段收到非预期报文: {pkt}")

        self.log(f"全部{self.num_packets}个数据包已确认!")
        return True

    # ==================== 连接终止 ====================
    def _teardown(self):
        """发送FIN终止连接"""
        self.log("-" * 50)
        self.log("  开始连接终止 (FIN)")
        self.log("-" * 50)

        fin = Packet(
            src_port=self.local_port,
            dst_port=self.server_addr[1],
            seq_num=self.num_packets,
            ack_num=0,
            flags=FLAG_FIN,
            student_id=0,
        )
        self._send_pkt(fin)

        # 等待 FIN+ACK (最多尝试3次)
        for attempt in range(3):
            pkt = self._recv_pkt(timeout=1.0)
            if pkt and pkt.is_fin() and pkt.is_ack():
                srv_time = pkt.payload.decode() if pkt.payload else ''
                self.log(f"收到FIN+ACK, 服务端时间={srv_time}, 连接正常终止")
                return
            if pkt is None:
                self.log(f"等待FIN+ACK超时 (第{attempt+1}次), 重传FIN")
                self._send_pkt(fin)
        self.log("连接终止完成 (超时退出)")

    # ==================== 统计汇总 ====================
    def _print_statistics(self):
        """使用 pandas 计算并打印汇总统计"""
        self.log("")
        self.log("=" * 60)
        self.log("                    汇总信息")
        self.log("=" * 60)

        # 丢包率: (总发送 - 唯一包数) / 总发送 * 100%
        # 即 重传次数 / 总发送次数
        if self.total_sent > 0:
            loss_rate = (self.total_sent - self.num_packets) / self.total_sent * 100.0
        else:
            loss_rate = 0.0
        self.log(f"  总发送次数(含重传): {self.total_sent}")
        self.log(f"  唯一数据包数:        {self.num_packets}")
        self.log(f"  丢包率:              {loss_rate:.2f}%")
        self.log(f"  重传次数:            {self.total_sent - self.num_packets}")
        self.log(f"")

        # RTT 统计 (使用 pandas)
        try:
            import pandas as pd
            if len(self.rtt_samples) > 0:
                rtt_series = pd.Series(self.rtt_samples)
                self.log(f"  --- RTT 统计 (pandas) ---")
                self.log(f"  RTT 样本数:    {len(self.rtt_samples)}")
                self.log(f"  最大 RTT:      {rtt_series.max():.3f} ms")
                self.log(f"  最小 RTT:      {rtt_series.min():.3f} ms")
                self.log(f"  平均 RTT:      {rtt_series.mean():.3f} ms")
                self.log(f"  RTT 标准差:    {rtt_series.std():.3f} ms")
                self.log(f"  RTT 中位数:    {rtt_series.median():.3f} ms")
            else:
                self.log(f"  (无RTT样本)")
        except ImportError:
            self.log("  (pandas未安装, 使用纯Python统计)")
            if len(self.rtt_samples) > 0:
                avg = sum(self.rtt_samples) / len(self.rtt_samples)
                var = sum((x - avg) ** 2 for x in self.rtt_samples) / len(self.rtt_samples)
                std = var ** 0.5
                self.log(f"  RTT 样本数:    {len(self.rtt_samples)}")
                self.log(f"  最大 RTT:      {max(self.rtt_samples):.3f} ms")
                self.log(f"  最小 RTT:      {min(self.rtt_samples):.3f} ms")
                self.log(f"  平均 RTT:      {avg:.3f} ms")
                self.log(f"  RTT 标准差:    {std:.3f} ms")

        self.log(f"")
        self.log(f"  --- 自适应超时 ---")
        self.log(f"  最终超时值:    {self.timeout*1000:.1f} ms")
        self.log(f"  初始超时值:    {DEFAULT_TIMEOUT*1000:.0f} ms")

        self.log("=" * 60)

    # ==================== 主入口 ====================
    def run(self):
        """完整的客户端执行流程"""
        self.log(f"可靠UDP客户端启动, 本地端口={self.local_port}")
        self.log(f"目标服务器: {self.server_addr}")

        # 1. 三次握手
        if not self._handshake():
            self.log("连接建立失败, 退出")
            self.log_f.close()
            self.sock.close()
            return

        # 2. 数据传输
        success = self._transfer()

        # 3. 连接终止
        if success:
            self._teardown()

        # 4. 统计
        self._print_statistics()

        # 清理
        self.log("客户端关闭")
        self.log_f.close()
        self.sock.close()


# ==================== 命令行入口 ====================
if __name__ == '__main__':
    if len(sys.argv) < 4:
        print("用法: python udp_client.py <serverIP> <serverPort> <studentID> [num_packets] [--fixed-size]")
        print("  serverIP     : 服务端IP地址")
        print("  serverPort   : 服务端端口号")
        print("  studentID    : 学号后4位数字 (如 1234)")
        print("  num_packets  : 数据包总数, 默认 30")
        print("  --fixed-size : 可选, 固定80字节载荷")
        sys.exit(1)

    server_ip = sys.argv[1]
    server_port = int(sys.argv[2])
    student_id_input = sys.argv[3]

    # 解析 studentID: 取后4位
    try:
        student_id_last4 = int(student_id_input)
        if student_id_last4 < 0 or student_id_last4 > 9999:
            print("错误: studentID应为0~9999之间的整数")
            sys.exit(1)
    except ValueError:
        print("错误: studentID应为整数")
        sys.exit(1)

    num_packets = 30
    fixed_size = False

    # 解析可选参数
    extra_args = sys.argv[4:]
    for arg in extra_args:
        if arg == '--fixed-size':
            fixed_size = True
        else:
            try:
                num_packets = int(arg)
            except ValueError:
                print(f"忽略未知参数: {arg}")

    client = UDPClient(server_ip, server_port, student_id_last4,
                       num_packets, fixed_size)
    client.run()
