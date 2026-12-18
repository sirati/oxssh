"""Seeded UDP network simulation for loopback benchmarks."""

import asyncio
import random
import socket
import time

HOST = "127.0.0.1"


def endpoint(kind):
    s = socket.socket(socket.AF_INET, kind)
    if kind == socket.SOCK_DGRAM:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    s.bind((HOST, 0))
    s.setblocking(False)
    return s


class Network:
    """Full duplex, per-direction FIFO bandwidth, independent random packet loss."""

    def __init__(self, args, server):
        self.loop = asyncio.get_running_loop()
        self.rng = random.Random(args.seed)
        self.delay = args.rtt_ms / 2000
        self.rate = args.mbps * 125000
        self.loss = args.loss
        self.server = server
        self.free = [0.0, 0.0]
        self.count = self.drops = self.wire_bytes = 0
        self.blackout = None
        self.blackout_drops = 0
        self.upstream = {}
        self.front = endpoint(socket.SOCK_DGRAM)
        self.loop.add_reader(self.front, self.receive, self.front, None)

    def receive(self, source, client):
        data, peer = source.recvfrom(65536)
        if client is None:
            if peer not in self.upstream:
                back = endpoint(socket.SOCK_DGRAM)
                self.upstream[peer] = back
                self.loop.add_reader(back, self.receive, back, peer)
            dest, addr = self.upstream[peer], self.server
        else:
            if peer != self.server:
                return
            dest, addr = self.front, client
        direction = int(client is None)
        self.count += 1
        self.wire_bytes += len(data)
        finish = max(self.free[direction], self.loop.time()) + len(data) / self.rate
        self.free[direction] = finish
        if self.blackout and self.blackout[0] <= finish < self.blackout[1]:
            self.blackout_drops += 1
            self.drops += 1
        elif self.rng.random() < self.loss:
            self.drops += 1
        else:
            self.loop.call_at(finish + self.delay, self.deliver, dest, data, addr)

    @staticmethod
    def deliver(dest, data, addr):
        if dest.fileno() >= 0:
            dest.sendto(data, addr)

    def close(self):
        for s in [self.front, *self.upstream.values()]:
            self.loop.remove_reader(s)
            s.close()
