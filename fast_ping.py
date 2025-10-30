#!/usr/bin/env python3
import argparse
import math
import errno
import os
import select
import socket
import struct
import sys
import time
from dataclasses import dataclass
from typing import Optional


try:
    import ctypes
    from ctypes import wintypes
except ImportError:
    ctypes = None  # type: ignore
    wintypes = None  # type: ignore


IP_REQ_TIMED_OUT = 11010


@dataclass
class PingReply:
    address: str
    ttl: Optional[int]
    rtt_ms: Optional[float]
    error: Optional[str]


class PingStats:
    def __init__(self) -> None:
        self.sent = 0
        self.received = 0
        self.rtt_min: Optional[float] = None
        self.rtt_max: Optional[float] = None
        self._rtt_sum = 0.0
        self._mean = 0.0
        self._m2 = 0.0
        self._last_rtt: Optional[float] = None
        self._jitter: Optional[float] = None
        self.started_at: Optional[float] = None
        self.finished_at: Optional[float] = None
        self.bytes_sent = 0
        self.bytes_received = 0

    @staticmethod
    def _packet_size(payload_size: int) -> int:
        icmp_header = 8
        ip_header = 20
        return payload_size + icmp_header + ip_header

    def record_send(self, payload_size: int) -> None:
        self.bytes_sent += self._packet_size(payload_size)

    def record_success(self, rtt_ms: float, payload_size: int) -> None:
        self.received += 1
        self._rtt_sum += rtt_ms
        self.rtt_min = rtt_ms if self.rtt_min is None else min(self.rtt_min, rtt_ms)
        self.rtt_max = rtt_ms if self.rtt_max is None else max(self.rtt_max, rtt_ms)
        delta = rtt_ms - self._mean
        self._mean += delta / self.received
        delta2 = rtt_ms - self._mean
        self._m2 += delta * delta2
        self.bytes_received += self._packet_size(payload_size)
        if self._last_rtt is not None:
            diff = abs(rtt_ms - self._last_rtt)
            if self._jitter is None:
                self._jitter = diff
            else:
                self._jitter += (diff - self._jitter) / 16
        self._last_rtt = rtt_ms

    @property
    def lost(self) -> int:
        return self.sent - self.received

    @property
    def loss_percent(self) -> float:
        if self.sent == 0:
            return 0.0
        return (self.lost / self.sent) * 100

    @property
    def rtt_avg(self) -> Optional[float]:
        if self.received == 0:
            return None
        return self._rtt_sum / self.received

    @property
    def rtt_stddev(self) -> Optional[float]:
        if self.received < 2:
            return None
        return math.sqrt(self._m2 / (self.received - 1))

    @property
    def jitter_peak(self) -> Optional[float]:
        if self.rtt_min is None or self.rtt_max is None:
            return None
        return self.rtt_max - self.rtt_min

    @property
    def jitter_ewma(self) -> Optional[float]:
        return self._jitter

    def mark_start(self) -> None:
        if self.started_at is None:
            self.started_at = time.perf_counter()

    def mark_end(self) -> None:
        if self.started_at is None:
            self.started_at = time.perf_counter()
        self.finished_at = time.perf_counter()

    @property
    def duration(self) -> Optional[float]:
        if self.started_at is None or self.finished_at is None:
            return None
        return max(self.finished_at - self.started_at, 0.0)

    @property
    def send_rate(self) -> Optional[float]:
        duration = self.duration
        if not duration:
            return None
        return self.sent / duration

    @property
    def receive_rate(self) -> Optional[float]:
        duration = self.duration
        if not duration:
            return None
        return self.received / duration


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="快速 ICMP Ping 工具")
    parser.add_argument("target", help="目标主机名或 IPv4 地址")
    parser.add_argument("-n", dest="count", type=int, default=4, help="要发送的回显请求数")
    parser.add_argument("-w", dest="timeout_ms", type=int, default=1000, help="单次请求超时时间 (毫秒)")
    parser.add_argument("-l", dest="size", type=int, default=32, help="ICMP 数据负载大小 (字节)")
    parser.add_argument("-t", dest="continuous", action="store_true", help="持续发送，直到 Ctrl+C")
    parser.add_argument("--interval", type=float, default=0.2, help="两次请求之间的间隔 (秒)")
    parser.add_argument("--concurrency", type=int, default=1, help="并发发送的最大请求数")
    parser.add_argument("-q", "--quiet", action="store_true", help="静默模式，仅在结束时输出统计信息")
    parser.add_argument("-v", "--verbose", action="store_true", help="显示扩展统计信息")
    return parser.parse_args()


def resolve_target(host: str) -> str:
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_IP)
    for family, _, _, _, sockaddr in infos:
        if family == socket.AF_INET:
            return sockaddr[0]
    raise ValueError("仅支持 IPv4 地址，请指定可解析的 IPv4 目标")


def prepare_payload(size: int, sequence: int) -> bytes:
    base = (b"abcdefghijklmnopqrstuvwabcdefghi" * ((size // 32) + 1))[:size]
    return base


def format_decimal(value: float) -> str:
    text = f"{value:.2f}"
    return text.rstrip("0").rstrip(".")


def format_bytes(num: int) -> str:
    if num <= 0:
        return "0B"
    units = ["B", "KiB", "MiB", "GiB", "TiB"]
    size = float(num)
    for unit in units:
        if size < 1024 or unit == units[-1]:
            if unit == "B":
                return f"{int(size)}{unit}"
            return f"{format_decimal(size)}{unit}"
        size /= 1024
    return f"{format_decimal(size)}TiB"


WINDOWS_STATUS_MESSAGES = {
    11001: "目标网络不可达",
    11002: "目标主机不可达",
    11003: "目标协议不可达",
    11004: "目标端口不可达",
    11005: "请求新增 MTU 时发生碎片，DF 置位",
    11006: "源路由失败",
    11007: "目标网络未知",
    11008: "目标主机未知",
    11009: "源主机隔离",
    11010: "请求超时",
    11011: "目标网络不可达",
    11012: "目标主机不可达",
    11013: "目标网络繁忙",
    11014: "目标主机繁忙",
    11015: "需要探测",
    11016: "发往的 IP 选项错误",
    11017: "需要来自源的路由",
    11050: "请求被筛选或拒绝",
}


class WindowsEchoClient:
    supports_async = False

    def __init__(self, address: str, timeout_ms: int) -> None:
        if ctypes is None or wintypes is None:
            raise RuntimeError("ctypes 未就绪，无法在 Windows 上执行 ICMP")
        self._iphlp = ctypes.WinDLL("iphlpapi", use_last_error=True)
        self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._setup_signatures()
        self._handle = self._iphlp.IcmpCreateFile()
        if self._handle == ctypes.c_void_p(-1).value:
            raise OSError("无法创建 ICMP 句柄")
        self._dest = struct.unpack("!I", socket.inet_aton(address))[0]
        self._timeout = max(timeout_ms, 1)

    def _setup_signatures(self) -> None:
        class IP_OPTION_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("Ttl", ctypes.c_ubyte),
                ("Tos", ctypes.c_ubyte),
                ("Flags", ctypes.c_ubyte),
                ("OptionsSize", ctypes.c_ubyte),
                ("OptionsData", ctypes.c_void_p),
            ]

        class ICMP_ECHO_REPLY(ctypes.Structure):
            _fields_ = [
                ("Address", wintypes.DWORD),
                ("Status", wintypes.DWORD),
                ("RoundTripTime", wintypes.DWORD),
                ("DataSize", wintypes.WORD),
                ("Reserved", wintypes.WORD),
                ("Data", ctypes.c_void_p),
                ("Options", IP_OPTION_INFORMATION),
            ]

        self._IP_OPTION_INFORMATION = IP_OPTION_INFORMATION
        self._ICMP_ECHO_REPLY = ICMP_ECHO_REPLY
        self._iphlp.IcmpCreateFile.restype = wintypes.HANDLE
        self._iphlp.IcmpCloseHandle.argtypes = [wintypes.HANDLE]
        self._iphlp.IcmpCloseHandle.restype = wintypes.BOOL
        self._iphlp.IcmpSendEcho.argtypes = [
            wintypes.HANDLE,
            wintypes.ULONG,
            ctypes.c_void_p,
            wintypes.WORD,
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
        ]
        self._iphlp.IcmpSendEcho.restype = wintypes.DWORD

    def close(self) -> None:
        if self._handle:
            self._iphlp.IcmpCloseHandle(self._handle)
            self._handle = None

    def ping_once(self, payload: bytes, _: Optional[int] = None) -> PingReply:
        send_buf = ctypes.create_string_buffer(payload)
        reply_size = ctypes.sizeof(self._ICMP_ECHO_REPLY) + len(payload) + 256
        reply_buf = ctypes.create_string_buffer(reply_size)
        res = self._iphlp.IcmpSendEcho(
            self._handle,
            self._dest,
            ctypes.byref(send_buf),
            len(payload),
            None,
            reply_buf,
            reply_size,
            self._timeout,
        )
        if res == 0:
            err = ctypes.get_last_error()
            message = WINDOWS_STATUS_MESSAGES.get(err, f"ICMP 错误 {err}")
            return PingReply(address="", ttl=None, rtt_ms=None, error=message)
        reply = ctypes.cast(reply_buf, ctypes.POINTER(self._ICMP_ECHO_REPLY)).contents
        if reply.Status != 0:
            status_message = WINDOWS_STATUS_MESSAGES.get(reply.Status, f"ICMP 状态 {reply.Status}")
            return PingReply(address="", ttl=None, rtt_ms=None, error=status_message)
        addr = socket.inet_ntoa(struct.pack("!I", reply.Address))
        return PingReply(address=addr, ttl=reply.Options.Ttl, rtt_ms=float(reply.RoundTripTime), error=None)


class RawSocketEchoClient:
    supports_async = True

    def __init__(self, address: str, timeout_ms: int) -> None:
        self._address = address
        self._timeout = timeout_ms / 1000
        proto = socket.getprotobyname("icmp")
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, proto)
        self._sock.settimeout(self._timeout)
        self._packet_id = os.getpid() & 0xFFFF
        self._async_enabled = False

    def close(self) -> None:
        self._sock.close()

    def enable_async(self) -> None:
        if not self._async_enabled:
            self._sock.setblocking(False)
            self._async_enabled = True

    def ping_once(self, payload: bytes, seq: int) -> PingReply:
        start = time.perf_counter()
        packet = self._build_packet(payload, seq)
        self._sock.sendto(packet, (self._address, 0))
        remaining = self._timeout
        while remaining > 0:
            ready, _, _ = select.select([self._sock], [], [], remaining)
            if not ready:
                return PingReply(address="", ttl=None, rtt_ms=None, error="请求超时")
            recv_time = time.perf_counter()
            raw, addr = self._sock.recvfrom(1024)
            parsed = self._parse_reply(raw)
            if parsed and parsed["id"] == self._packet_id and parsed["seq"] == seq:
                rtt = (recv_time - start) * 1000
                return PingReply(address=addr[0], ttl=parsed["ttl"], rtt_ms=rtt, error=None)
            remaining = self._timeout - (recv_time - start)
        return PingReply(address="", ttl=None, rtt_ms=None, error="请求超时")

    def send_echo(self, payload: bytes, seq: int) -> None:
        packet = self._build_packet(payload, seq)
        self._sock.sendto(packet, (self._address, 0))

    def poll_replies(self, timeout: float):
        if timeout is None:
            timeout = 0.0
        ready, _, _ = select.select([self._sock], [], [], max(timeout, 0.0))
        if not ready:
            return []
        replies = []
        while True:
            try:
                raw, addr = self._sock.recvfrom(1024)
            except BlockingIOError:
                break
            except OSError as exc:
                if exc.errno in {errno.EWOULDBLOCK, errno.EAGAIN, 10035}:
                    break
                raise
            parsed = self._parse_reply(raw)
            if not parsed:
                continue
            replies.append(
                (
                    parsed["seq"],
                    PingReply(address=addr[0], ttl=parsed["ttl"], rtt_ms=None, error=None),
                )
            )
        return replies

    def _build_packet(self, payload: bytes, seq: int) -> bytes:
        header = struct.pack("!BBHHH", 8, 0, 0, self._packet_id, seq)
        checksum = self._checksum(header + payload)
        return struct.pack("!BBHHH", 8, 0, checksum, self._packet_id, seq) + payload

    def _parse_reply(self, packet: bytes) -> Optional[dict]:
        if len(packet) < 28:
            return None
        ttl = packet[8]
        icmp_header = packet[20:28]
        icmp_type, code, _, pkt_id, sequence = struct.unpack("!BBHHH", icmp_header)
        if icmp_type == 0 and code == 0:
            return {"ttl": ttl, "id": pkt_id, "seq": sequence}
        return None

    @staticmethod
    def _checksum(data: bytes) -> int:
        if len(data) % 2:
            data += b"\x00"
        total = 0
        for i in range(0, len(data), 2):
            total += (data[i] << 8) + data[i + 1]
        while total >> 16:
            total = (total & 0xFFFF) + (total >> 16)
        return ~total & 0xFFFF


def build_client(address: str, timeout_ms: int):
    try:
        return RawSocketEchoClient(address, timeout_ms)
    except PermissionError:
        if sys.platform.startswith("win"):
            return WindowsEchoClient(address, timeout_ms)
        raise
    except OSError as exc:
        if sys.platform.startswith("win"):
            return WindowsEchoClient(address, timeout_ms)
        raise exc


def print_header(target: str, address: str, size: int) -> None:
    print(f"正在 Ping {target} [{address}] 具有 {size} 字节的数据:\n")


def print_quiet_header(target: str, address: str, args: argparse.Namespace, async_mode: bool) -> None:
    mode = "异步" if async_mode else "同步"
    concurrency = args.concurrency if async_mode else 1
    lines = [
        f"目标: {target} [{address}]",
        f"负载: {args.size} 字节",
        f"超时: {args.timeout_ms}ms",
        f"模式: {mode}, 并发={concurrency}",
        f"间隔: {format_decimal(args.interval * 1000)}ms",
        "静默模式: 输出仅限统计信息",
    ]
    print("配置概览:")
    for line in lines:
        print(f"    {line}")
    print()


def emit_reply(reply: PingReply, size: int, quiet: bool) -> None:
    if quiet:
        return
    if reply.error:
        print(reply.error + "。")
        return
    ttl = "" if reply.ttl is None else f" TTL={reply.ttl}"
    rtt = "时间<1ms" if reply.rtt_ms is not None and reply.rtt_ms < 1 else f"时间={int(reply.rtt_ms)}ms"
    print(f"来自 {reply.address} 的回复: 字节={size} {rtt}{ttl}")


def run_sequential_ping(client, target: str, address: str, args: argparse.Namespace, stats: PingStats) -> None:
    if args.quiet:
        print_quiet_header(target, address, args, async_mode=False)
    else:
        print_header(target, address, args.size)
    sequence = 0
    try:
        while True:
            sequence += 1
            if stats.started_at is None:
                stats.mark_start()
            payload = prepare_payload(args.size, sequence)
            icmp_seq = sequence & 0xFFFF
            stats.sent += 1
            stats.record_send(args.size)
            reply = client.ping_once(payload, icmp_seq)
            if not reply.error and reply.rtt_ms is not None:
                stats.record_success(reply.rtt_ms, args.size)
            emit_reply(reply, args.size, args.quiet)
            if not args.continuous and sequence >= args.count:
                break
            time.sleep(max(args.interval, 0.0))
    except KeyboardInterrupt:
        print()
    finally:
        stats.mark_end()
        client.close()
        print_summary(target, address, stats, args.verbose)


def run_async_ping(client, target: str, address: str, args: argparse.Namespace, stats: PingStats) -> None:
    if not getattr(client, "supports_async", False):
        raise RuntimeError("当前客户端不支持异步模式")
    if args.quiet:
        print_quiet_header(target, address, args, async_mode=True)
    else:
        print_header(target, address, args.size)
    timeout_s = max(args.timeout_ms / 1000, 0.0)
    send_interval = max(args.interval, 0.0)
    inflight: dict[int, list[float]] = {}
    inflight_total = 0
    sequence = 0
    last_send = 0.0
    stats.mark_start()
    client.enable_async()  # type: ignore[attr-defined]
    try:
        while True:
            now = time.perf_counter()
            # 发送新的请求，尊重并发上限与发包间隔
            while (
                (args.continuous or sequence < args.count)
                and inflight_total < args.concurrency
                and (send_interval == 0.0 or now - last_send >= send_interval)
            ):
                sequence += 1
                payload = prepare_payload(args.size, sequence)
                icmp_seq = sequence & 0xFFFF
                stats.sent += 1
                stats.record_send(args.size)
                client.send_echo(payload, icmp_seq)  # type: ignore[attr-defined]
                inflight.setdefault(icmp_seq, []).append(now)
                inflight_total += 1
                last_send = now
                if send_interval > 0.0:
                    break
                now = time.perf_counter()

            if inflight_total == 0 and not (args.continuous or sequence < args.count):
                break

            # 计算等待时间，用于等待响应或下一次发送窗口
            wait_until_next_send = 0.0
            if (
                send_interval > 0.0
                and (args.continuous or sequence < args.count)
                and inflight_total < args.concurrency
            ):
                wait_until_next_send = max(0.0, (last_send + send_interval) - now)
            poll_timeout = timeout_s if timeout_s > 0 else 0.0
            if send_interval > 0.0:
                poll_timeout = min(
                    poll_timeout if poll_timeout > 0 else timeout_s,
                    wait_until_next_send if wait_until_next_send > 0 else poll_timeout,
                )
            if send_interval == 0.0:
                poll_timeout = min(poll_timeout if poll_timeout > 0 else timeout_s, 0.01)
            poll_timeout = max(poll_timeout, 0.0)

            replies = client.poll_replies(poll_timeout)  # type: ignore[attr-defined]
            recv_time = time.perf_counter()
            for seq_id, reply in replies:
                queue = inflight.get(seq_id)
                if not queue:
                    continue
                sent_at = queue.pop(0)
                inflight_total = max(inflight_total - 1, 0)
                if not queue:
                    inflight.pop(seq_id, None)
                rtt_ms = (recv_time - sent_at) * 1000
                reply.rtt_ms = rtt_ms
                stats.record_success(rtt_ms, args.size)
                emit_reply(reply, args.size, args.quiet)

            # 检查是否存在超时请求
            now = time.perf_counter()
            if inflight_total > 0:
                for seq_id in list(inflight.keys()):
                    queue = inflight.get(seq_id)
                    if not queue:
                        inflight.pop(seq_id, None)
                        continue
                    expired = False
                    while queue and (timeout_s == 0.0 or now - queue[0] >= timeout_s):
                        queue.pop(0)
                        inflight_total = max(inflight_total - 1, 0)
                        expired = True
                        if not args.quiet:
                            print("请求超时。")
                    if not queue:
                        inflight.pop(seq_id, None)

    except KeyboardInterrupt:
        print()
    finally:
        stats.mark_end()
        client.close()
        print_summary(target, address, stats, args.verbose)


def run_ping(client, target: str, address: str, args: argparse.Namespace, stats: PingStats) -> None:
    if args.concurrency < 1:
        raise ValueError("并发数必须至少为 1")
    async_capable = getattr(client, "supports_async", False)
    should_async = async_capable and (args.concurrency > 1 or args.interval <= 0.0)
    if should_async:
        run_async_ping(client, target, address, args, stats)
    else:
        run_sequential_ping(client, target, address, args, stats)


def print_summary(target: str, address: str, stats: PingStats, verbose: bool) -> None:
    print(f"Ping 统计信息 ({target} [{address}]):")
    print(
        f"    数据包: 已发送 = {stats.sent}, 已接收 = {stats.received}, 丢失 = {stats.lost} ({stats.loss_percent:.3f}% 丢失)"
    )
    if not verbose:
        if stats.received == 0:
            return
        rtt_min = format_decimal(stats.rtt_min or 0.0)
        rtt_max = format_decimal(stats.rtt_max or 0.0)
        rtt_avg = format_decimal(stats.rtt_avg or 0.0)
        print("往返行程的估计时间(毫秒):")
        print(f"    最短 = {rtt_min}ms, 最长 = {rtt_max}ms, 平均 = {rtt_avg}ms")
        return
    duration = stats.duration
    total_bytes_sent = stats.bytes_sent
    total_bytes_received = stats.bytes_received
    total_bytes = total_bytes_sent + total_bytes_received
    if duration:
        total_ms = format_decimal(duration * 1000)
        print("性能汇总:")
        print(f"    总耗时 = {total_ms}ms")
        if stats.sent:
            send_rate = stats.send_rate or 0.0
            print(f"    平均发送速率 = {format_decimal(send_rate)} 次/秒")
            print(f"    平均发送间隔 = {format_decimal((duration / stats.sent) * 1000)}ms")
        if stats.received:
            receive_rate = stats.receive_rate or 0.0
            print(f"    平均成功速率 = {format_decimal(receive_rate)} 次/秒")
            print(f"    平均成功间隔 = {format_decimal((duration / stats.received) * 1000)}ms")
    if total_bytes > 0:
        print("流量统计:")
        print(f"    发送数据量 = {format_bytes(total_bytes_sent)}")
        print(f"    接收数据量 = {format_bytes(total_bytes_received)}")
        print(f"    总计 = {format_bytes(total_bytes)}")
    if duration and total_bytes > 0:
        up_mbps = (total_bytes_sent * 8) / duration / 1_000_000
        down_mbps = (total_bytes_received * 8) / duration / 1_000_000
        total_mbps = (total_bytes * 8) / duration / 1_000_000
        print("带宽估计:")
        print(f"    上行均速 = {format_decimal(up_mbps)} Mbps")
        print(f"    下行均速 = {format_decimal(down_mbps)} Mbps")
        print(f"    总体均速 = {format_decimal(total_mbps)} Mbps")
    if stats.received == 0:
        return
    jitter_details = []
    peak = stats.jitter_peak
    if peak is not None:
        jitter_details.append(f"峰谷差 = {format_decimal(peak)}ms")
    stddev = stats.rtt_stddev
    if stddev is not None:
        jitter_details.append(f"RTT 标准差 = {format_decimal(stddev)}ms")
    ewma = stats.jitter_ewma
    if ewma is not None:
        jitter_details.append(f"RFC 3550 平滑抖动 = {format_decimal(ewma)}ms")
    if jitter_details:
        print("抖动分析:")
        for item in jitter_details:
            print(f"    {item}")
    rtt_min = format_decimal(stats.rtt_min or 0.0)
    rtt_max = format_decimal(stats.rtt_max or 0.0)
    rtt_avg = format_decimal(stats.rtt_avg or 0.0)
    print("往返行程的估计时间(毫秒):")
    print(f"    最短 = {rtt_min}ms, 最长 = {rtt_max}ms, 平均 = {rtt_avg}ms")


def main() -> None:
    args = parse_args()
    address = resolve_target(args.target)
    timeout_ms = max(args.timeout_ms, 1)
    size = max(args.size, 1)
    args.timeout_ms = timeout_ms
    args.size = size
    try:
        client = build_client(address, timeout_ms)
    except PermissionError:
        print("需要更高权限才能发送原始 ICMP，请以管理员或 root 身份运行。")
        sys.exit(1)
    stats = PingStats()
    run_ping(client, args.target, address, args, stats)


if __name__ == "__main__":
    main()
