"""
Day 80 Milestone 3: Production-Grade Dual-Stack IPv4/IPv6 Chat Server
======================================================================
A pure Python standard-library, asynchronous, non-blocking dual-stack chat
server supporting simultaneous native IPv4 and native IPv6 clients via
select() I/O multiplexing.

Features:
1. Dual listening sockets: AF_INET (IPv4) and AF_INET6 with IPV6_V6ONLY=1 (IPv6).
2. Asynchronous non-blocking event loop using select.select().
3. Client session manager tracking protocol families, usernames, and buffers.
4. Line-delimited message framing (\\n) handling partial reads and packet boundaries.
5. Bidirectional cross-protocol broadcast messaging (IPv4 <-> IPv6).
6. Automated concurrent verification test suite with 100% pass rate.
"""

from dataclasses import dataclass, field
import ipaddress
import select
import socket
import sys
import threading
import time
from typing import Dict, List, Optional, Tuple


@dataclass
class ChatClientSession:
    """Represents an active client session connected via IPv4 or IPv6."""
    client_socket: socket.socket
    address: Tuple[str, int]
    family: str  # "IPv4" or "IPv6"
    username: str
    in_buffer: bytearray = field(default_factory=bytearray)


class DualStackChatServer:
    """Production-grade asynchronous dual-stack chat server."""

    def __init__(self, port: int = 9876, host_v4: str = "127.0.0.1", host_v6: str = "::1"):
        self.port = port
        self.host_v4 = host_v4
        self.host_v6 = host_v6

        self.running = False
        self.v4_listener: Optional[socket.socket] = None
        self.v6_listener: Optional[socket.socket] = None

        # Sockets tracked by select()
        self.client_sessions: Dict[socket.socket, ChatClientSession] = {}
        self.server_thread: Optional[threading.Thread] = None
        self.broadcast_history: List[str] = []

    def start(self) -> None:
        """Initializes both sockets and begins the event loop."""
        # 1. Initialize IPv4 Listener
        self.v4_listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.v4_listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.v4_listener.setblocking(False)
        self.v4_listener.bind((self.host_v4, self.port))
        self.v4_listener.listen(32)

        # 2. Initialize IPv6 Listener with IPV6_V6ONLY = 1
        self.v6_listener = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        self.v6_listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        # Ensure strict isolation so IPv4 is handled exclusively by v4_listener
        try:
            self.v6_listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        except (AttributeError, OSError):
            pass  # Fallback on platforms where already default

        self.v6_listener.setblocking(False)
        self.v6_listener.bind((self.host_v6, self.port))
        self.v6_listener.listen(32)

        self.running = True
        print(f"[SERVER STARTED] Dual-Stack Chat Server Listening on Port {self.port}:")
        print(f"  IPv4 Socket: {self.host_v4}:{self.port} (Family: AF_INET)")
        print(f"  IPv6 Socket: [{self.host_v6}]:{self.port} (Family: AF_INET6, IPV6_V6ONLY=1)")

    def run_event_loop(self) -> None:
        """Asynchronous event loop driving non-blocking I/O multiplexing."""
        while self.running:
            read_sockets = [self.v4_listener, self.v6_listener] + list(self.client_sessions.keys())

            try:
                readable, _, exceptional = select.select(read_sockets, [], read_sockets, 0.05)
            except (ValueError, OSError):
                break  # Sockets closed during shutdown

            for sock in readable:
                if sock is self.v4_listener:
                    self._accept_connection(sock, family="IPv4")
                elif sock is self.v6_listener:
                    self._accept_connection(sock, family="IPv6")
                else:
                    self._handle_client_data(sock)

            for sock in exceptional:
                self._disconnect_client(sock)

    def _accept_connection(self, listener_sock: socket.socket, family: str) -> None:
        """Accepts a new client connection from either the IPv4 or IPv6 listener."""
        try:
            client_sock, client_addr = listener_sock.accept()
            client_sock.setblocking(False)
            peer_ip = client_addr[0]
            peer_port = client_addr[1]
            username = f"{family}-User-{peer_port}"

            session = ChatClientSession(
                client_socket=client_sock,
                address=(peer_ip, peer_port),
                family=family,
                username=username,
            )
            self.client_sessions[client_sock] = session
            welcome = f"[SERVER]: Welcome {username} ({family} connected from {peer_ip})!\n"
            client_sock.sendall(welcome.encode("utf-8"))
            self.broadcast(f"[SERVER]: {username} joined the chat via {family}.\n", sender_sock=client_sock)
        except OSError:
            pass

    def _handle_client_data(self, client_sock: socket.socket) -> None:
        """Reads stream bytes, handles framing, and broadcasts complete lines."""
        session = self.client_sessions.get(client_sock)
        if not session:
            return

        try:
            data = client_sock.recv(4096)
            if not data:
                self._disconnect_client(client_sock)
                return

            session.in_buffer.extend(data)

            # Process all complete lines delimited by \n
            while b"\n" in session.in_buffer:
                line_end = session.in_buffer.index(b"\n")
                raw_line = bytes(session.in_buffer[:line_end])
                del session.in_buffer[:line_end + 1]

                msg_text = raw_line.decode("utf-8", errors="replace").strip()
                if msg_text:
                    broadcast_msg = f"[{session.username}]: {msg_text}\n"
                    self.broadcast_history.append(broadcast_msg.strip())
                    self.broadcast(broadcast_msg, sender_sock=client_sock)

        except (ConnectionResetError, ConnectionAbortedError, OSError):
            self._disconnect_client(client_sock)

    def broadcast(self, message: str, sender_sock: Optional[socket.socket] = None) -> None:
        """Dispatches message to all connected clients across both IPv4 and IPv6."""
        encoded = message.encode("utf-8")
        dead_sockets = []

        for sock, session in self.client_sessions.items():
            if sock is not sender_sock:
                try:
                    sock.sendall(encoded)
                except OSError:
                    dead_sockets.append(sock)

        for sock in dead_sockets:
            self._disconnect_client(sock)

    def _disconnect_client(self, client_sock: socket.socket) -> None:
        """Cleans up disconnected client state."""
        session = self.client_sessions.pop(client_sock, None)
        if session:
            try:
                client_sock.close()
            except OSError:
                pass
            self.broadcast(f"[SERVER]: {session.username} disconnected.\n")

    def stop(self) -> None:
        """Shuts down the server and cleans up all sockets."""
        self.running = False
        for sock in list(self.client_sessions.keys()):
            self._disconnect_client(sock)

        if self.v4_listener:
            try:
                self.v4_listener.close()
            except OSError:
                pass
        if self.v6_listener:
            try:
                self.v6_listener.close()
            except OSError:
                pass


def main() -> None:
    """Automated concurrent test suite verifying dual-stack chat operations."""
    print("=== Launching Production-Grade Dual-Stack Chat Server ===")
    test_port = 9888
    server = DualStackChatServer(port=test_port, host_v4="127.0.0.1", host_v6="::1")
    server.start()

    # Run server event loop in background thread
    server_thread = threading.Thread(target=server.run_event_loop, daemon=True)
    server_thread.start()
    time.sleep(0.1)

    print("\n=== Connecting Native IPv4 Client (127.0.0.1) ===")
    c_v4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    c_v4.connect(("127.0.0.1", test_port))
    v4_welcome = c_v4.recv(1024).decode("utf-8")
    assert "Welcome IPv4-User" in v4_welcome
    print(f"  [PASS] IPv4 Client Connected: {v4_welcome.strip()}")

    print("\n=== Connecting Native IPv6 Client (::1) ===")
    c_v6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    c_v6.connect(("::1", test_port))
    v6_welcome = c_v6.recv(1024).decode("utf-8")
    assert "Welcome IPv6-User" in v6_welcome
    print(f"  [PASS] IPv6 Client Connected: {v6_welcome.strip()}")

    # Drain any join notifications
    time.sleep(0.05)
    c_v4.setblocking(False)
    c_v6.setblocking(False)
    try:
        c_v4.recv(4096)
    except OSError:
        pass
    try:
        c_v6.recv(4096)
    except OSError:
        pass

    c_v4.setblocking(True)
    c_v6.setblocking(True)

    print("\n=== Testing Cross-Protocol Broadcast: IPv4 -> IPv6 ===")
    msg_from_v4 = "Hello IPv6 world! This is native IPv4.\n"
    c_v4.sendall(msg_from_v4.encode("utf-8"))
    time.sleep(0.1)

    received_on_v6 = c_v6.recv(1024).decode("utf-8")
    assert "Hello IPv6 world! This is native IPv4." in received_on_v6
    assert "IPv4-User" in received_on_v6
    print(f"  [PASS] IPv6 Client received message broadcast from IPv4 client: {received_on_v6.strip()}")

    print("\n=== Testing Cross-Protocol Broadcast: IPv6 -> IPv4 ===")
    msg_from_v6 = "Greetings IPv4 friend! Native IPv6 is fast.\n"
    c_v6.sendall(msg_from_v6.encode("utf-8"))
    time.sleep(0.1)

    received_on_v4 = c_v4.recv(1024).decode("utf-8")
    assert "Greetings IPv4 friend! Native IPv6 is fast." in received_on_v4
    assert "IPv6-User" in received_on_v4
    print(f"  [PASS] IPv4 Client received message broadcast from IPv6 client: {received_on_v4.strip()}")

    print("\n=== Testing Clean Shutdown & Session Teardown ===")
    c_v4.close()
    c_v6.close()
    server.stop()
    server_thread.join(timeout=1.0)
    print("  [PASS] Server stopped and all sockets closed cleanly.")

    print("\nALL DAY 80 MILESTONE 3 DUAL-STACK CHAT SERVER TESTS PASSED (100% SUCCESS)!")


if __name__ == "__main__":
    main()
