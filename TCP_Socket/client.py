#!/usr/bin/env python3
"""
=============================================================================
  计算机网络课程实习 — TCP 自定义协议客户端
  功能：将文件按随机分块发送给服务器逐段反转，最终生成本地全文件反转输出
  运行：python client.py <serverIP> <serverPort> <Lmin> <Lmax> <chunk_seed>
  示例：python client.py 127.0.0.1 8888 50 100 42
=============================================================================
"""

import socket
import struct
import random
import sys
import os
from datetime import datetime

TYPE_INITIALIZATION  = 1#初始化包
TYPE_AGREE           = 2#同意包
TYPE_REVERSE_REQUEST = 3#反转请求包
TYPE_REVERSE_ANSWER  = 4#反转回答包 

def log_event(message):
    ts = datetime.now().strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]
    with open('run_log.txt', 'a', encoding='utf-8') as f:
        f.write('[' + ts + '] ' + message + chr(10))

def recv_exact(sock, n):
    data = b''
    while len(data) < n:
        chunk = sock.recv(min(n - len(data), 4096))
        if not chunk:
            raise ConnectionError('Server closed connection')
        data += chunk
    return data

def generate_chunks(file_size, Lmin, Lmax, seed):
    random.seed(seed)
    chunks = []
    remaining = file_size
    while remaining > 0:
        if remaining <= Lmax:
            chunks.append(remaining)
            remaining = 0
        else:
            chunk_len = random.randint(Lmin, Lmax)
            if chunk_len > remaining:
                chunk_len = remaining
            chunks.append(chunk_len)
            remaining -= chunk_len
    return chunks

def main():
    if len(sys.argv) != 6:
        print('Usage: python client.py <serverIP> <serverPort> <Lmin> <Lmax> <chunk_seed>')
        sys.exit(1)
    server_ip   = sys.argv[1]
    server_port = int(sys.argv[2])
    Lmin        = int(sys.argv[3])
    Lmax        = int(sys.argv[4])
    chunk_seed  = int(sys.argv[5])
    if Lmin < 1 or Lmax < Lmin:
        print('Error: must satisfy 1 <= Lmin <= Lmax')
        sys.exit(1)
    input_file  = 'sample.txt'
    output_file = 'reversed_output.txt'
    with open('run_log.txt', 'w', encoding='utf-8') as f:
        f.write('=== Client Log ===' + chr(10))
    log_event('[CLIENT] Parameters: server=' + server_ip + ':' + str(server_port) + ', Lmin=' + str(Lmin) + ', Lmax=' + str(Lmax) + ', chunk_seed=' + str(chunk_seed))
    if not os.path.exists(input_file):
        print('Error: input file not found!')
        sys.exit(1)
    with open(input_file, 'r', encoding='ascii') as f:
        original_text = f.read()
    file_size = len(original_text)
    log_event('[CLIENT] File size: ' + str(file_size) + ' bytes')
    print('[CLIENT] File loaded: ' + str(file_size) + ' bytes')
    chunks = generate_chunks(file_size, Lmin, Lmax, chunk_seed)
    N = len(chunks)
    log_event('[CLIENT] Chunks: ' + str(chunks) + ' N=' + str(N))
    print('[CLIENT] Chunks: ' + str(chunks))
    print('[CLIENT] Total blocks N = ' + str(N))
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.connect((server_ip, server_port))
        log_event('[CLIENT] Connected')
        print('[CLIENT] Connected')
        init_msg  = struct.pack('!H', TYPE_INITIALIZATION)
        init_msg += struct.pack('!I', N)
        sock.sendall(init_msg)
        log_event('[CLIENT] Sent Init: N=' + str(N))
        print('[CLIENT] >>> Init (N=' + str(N) + ')')
        agree_data = recv_exact(sock, 2)
        agree_type = struct.unpack('!H', agree_data)[0]
        if agree_type != TYPE_AGREE:
            print('Error: bad agree type')
            sys.exit(1)
        log_event('[CLIENT] Got agree')
        print('[CLIENT] <<< Agree')
        reversed_segments = []
        offset = 0
        for i, chunk_len in enumerate(chunks, start=1):
            segment = original_text[offset:offset + chunk_len]
            segment_bytes = segment.encode('ascii')
            offset += chunk_len
            request  = struct.pack('!H', TYPE_REVERSE_REQUEST)
            request += struct.pack('!I', len(segment_bytes))
            request += segment_bytes
            sock.sendall(request)
            log_event('[CLIENT] Sent req #' + str(i) + ' len=' + str(len(segment_bytes)))
            type_bytes = recv_exact(sock, 2)
            resp_type  = struct.unpack('!H', type_bytes)[0]
            if resp_type != TYPE_REVERSE_ANSWER:
                print('Error: bad answer type')
                break
            len_bytes = recv_exact(sock, 4)
            resp_len  = struct.unpack('!I', len_bytes)[0]
            reversed_bytes = recv_exact(sock, resp_len)
            reversed_text  = reversed_bytes.decode('ascii')
            reversed_segments.append(reversed_text)
            log_event('[CLIENT] Got ans #' + str(i) + ' len=' + str(resp_len))
            display = reversed_text if len(reversed_text) <= 80 else reversed_text[:77] + '...'
            print('第' + str(i) + '块：' + display)
        full_reversed = original_text[::-1]
        with open(output_file, 'w', encoding='ascii') as f:
            f.write(full_reversed)
        log_event('[CLIENT] Output: ' + output_file + ' ' + str(len(full_reversed)) + ' bytes')
        print('[CLIENT] Output: ' + output_file + ' (' + str(len(full_reversed)) + ' bytes)')
        reconstructed = ''.join(reversed(reversed_segments))
        if reconstructed == full_reversed:
            print('[CLIENT] Verification PASSED')
        else:
            print('[CLIENT] Verification FAILED')
    except Exception as e:
        print('Error: ' + str(e))
        log_event('[CLIENT] Error: ' + str(e))
    finally:
        sock.close()
        log_event('[CLIENT] Closed')

if __name__ == '__main__':
    main()
