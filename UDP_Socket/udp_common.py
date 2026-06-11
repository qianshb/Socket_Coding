"""
udp_common.py — 自定义可靠UDP应用层协议公共模块

协议首部格式 (20字节):
  0                   1                   2                   3
  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 |          Source Port          |       Destination Port         |
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 |                        Sequence Number                        |
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 |                     Acknowledgment Number                     |
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 |    Flags      |   Reserved    |          StudentID            |
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 |         Data Length           |           Checksum            |
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 |                             Data                              |
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

Flags:
  SYN  = 0x01  连接建立请求
  ACK  = 0x02  确认应答
  FIN  = 0x04  连接终止请求
  DATA = 0x08  数据报文
  RST  = 0x10  连接重置
"""

import struct

# ---------- 协议常量 ----------
HEADER_FORMAT = "!HHIIBBHHH"   # 网络字节序，共20字节
HEADER_SIZE   = struct.calcsize(HEADER_FORMAT)

# 标志位
FLAG_SYN  = 0x01
FLAG_ACK  = 0x02
FLAG_FIN  = 0x04
FLAG_DATA = 0x08
FLAG_RST  = 0x10

# StudentID XOR 密钥
STUDENT_ID_XOR_KEY = 0x5A3C

# 发送窗口最大字节数
MAX_WINDOW_BYTES = 400

# 每个UDP数据包中有效载荷的最小/最大字节数
MIN_PAYLOAD = 40
MAX_PAYLOAD = 80

# 默认超时 (秒)
DEFAULT_TIMEOUT = 0.3


class Packet:
    """自定义协议报文"""

    def __init__(self, src_port=0, dst_port=0, seq_num=0, ack_num=0,
                 flags=0, student_id=0, payload=b''):
        self.src_port    = src_port
        self.dst_port    = dst_port
        self.seq_num     = seq_num
        self.ack_num     = ack_num
        self.flags       = flags
        self.student_id  = student_id
        self.payload     = payload
        self.data_length = len(payload)
        self.checksum    = 0

    # ---------- 序列化 / 反序列化 ----------
    def pack(self) -> bytes:
        """将报文打包为 bytes"""
        header_wo_csum = struct.pack(
            HEADER_FORMAT,
            self.src_port, self.dst_port,
            self.seq_num, self.ack_num,
            self.flags, 0,          # reserved = 0
            self.student_id,
            self.data_length,
            0                       # checksum 暂填0
        )
        self.checksum = self._compute_checksum(header_wo_csum + self.payload)

        header = struct.pack(
            HEADER_FORMAT,
            self.src_port, self.dst_port,
            self.seq_num, self.ack_num,
            self.flags, 0,
            self.student_id,
            self.data_length,
            self.checksum
        )
        return header + self.payload

    @classmethod
    def unpack(cls, data: bytes):
        """从 bytes 反序列化为 Packet；数据不足则返回 None"""
        if len(data) < HEADER_SIZE:
            return None
        (src_port, dst_port, seq_num, ack_num,
         flags, _reserved, student_id,
         data_length, checksum) = struct.unpack(HEADER_FORMAT, data[:HEADER_SIZE])

        payload = data[HEADER_SIZE:HEADER_SIZE + data_length]
        pkt = cls(src_port, dst_port, seq_num, ack_num,
                  flags, student_id, payload)
        pkt.checksum = checksum
        return pkt

    # ---------- 简单校验和 ----------
    @staticmethod
    def _compute_checksum(data: bytes) -> int:
        """16-bit XOR 校验和"""
        if len(data) % 2:
            data += b'\x00'
        csum = 0
        for i in range(0, len(data), 2):
            word = (data[i] << 8) | data[i + 1]
            csum ^= word
        return csum & 0xFFFF

    # ---------- 标志位判断 ----------
    def is_syn(self)  -> bool: return bool(self.flags & FLAG_SYN)
    def is_ack(self)  -> bool: return bool(self.flags & FLAG_ACK)
    def is_fin(self)  -> bool: return bool(self.flags & FLAG_FIN)
    def is_data(self) -> bool: return bool(self.flags & FLAG_DATA)
    def is_rst(self)  -> bool: return bool(self.flags & FLAG_RST)

    # ---------- 调试输出 ----------
    def flag_names(self) -> str:
        names = []
        if self.is_syn():  names.append('SYN')
        if self.is_ack():  names.append('ACK')
        if self.is_fin():  names.append('FIN')
        if self.is_data(): names.append('DATA')
        if self.is_rst():  names.append('RST')
        return ','.join(names) if names else 'NONE'

    def __repr__(self):
        return (f"Packet(seq={self.seq_num}, ack={self.ack_num}, "
                f"flags=[{self.flag_names()}], len={self.data_length})")


# ---------- 工具函数 ----------
def compute_student_id(last_4_digits: int) -> int:
    """计算 StudentID 字段: 学号后4位 XOR 0x5A3C"""
    return (last_4_digits & 0xFFFF) ^ STUDENT_ID_XOR_KEY


def validate_student_id(received: int) -> tuple:
    """
    验证 StudentID 是否合法。
    返回 (is_valid, decoded_id)
    """
    decoded = received ^ STUDENT_ID_XOR_KEY
    return (0 <= decoded <= 9999, decoded)
