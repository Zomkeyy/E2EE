# server.py
import socket
import threading
from database import validate_user   # <-- NEW: using DB instead of users.json

HOST = '127.0.0.1'
PORT = 5555

# Map connection socket -> username
clients = {}
lock = threading.Lock()

def broadcast_raw(message: bytes, exclude_conn=None):
    """Send raw bytes to all clients except exclude_conn."""
    with lock:
        for conn in list(clients.keys()):
            if conn is not exclude_conn:
                try:
                    conn.send(message)
                except:
                    try:
                        uname = clients.pop(conn)
                        conn.close()
                        print(f"Removed broken connection for {uname}")
                    except:
                        pass

def handle_client(conn, addr):
    try:
        # Expect login: "LOGIN username password"
        data = conn.recv(4096).decode(errors='ignore')
        if not data:
            conn.close()
            return

        parts = data.strip().split()
        if len(parts) != 3 or parts[0] != "LOGIN":
            conn.send("LOGIN_FAILED".encode())
            conn.close()
            return

        _, username, password = parts

        # Validate using database
        if not validate_user(username, password):
            conn.send("LOGIN_FAILED".encode())
            conn.close()
            return

        # Login success
        conn.send("LOGIN_SUCCESS".encode())
        with lock:
            clients[conn] = username
        print(f"{username} logged in from {addr}")

        # Now listen for messages
        while True:
            data = conn.recv(16384)
            if not data:
                break

            text = data.decode(errors='ignore').strip()
            if not text:
                continue

            # AES key distribution
            if text.startswith("AESKEY:"):
                payload = text.split("AESKEY:", 1)[1]
                tag_msg = f"AESKEY:{clients[conn]}:{payload}"
                broadcast_raw(tag_msg.encode(), exclude_conn=conn)

            # Encrypted chat messages
            else:
                tag_msg = f"MSG:{clients[conn]}:{text}"
                broadcast_raw(tag_msg.encode(), exclude_conn=conn)

    except Exception as e:
        print("Client handler error:", e)

    finally:
        with lock:
            if conn in clients:
                name = clients.pop(conn)
                print(f"{name} disconnected")
        try:
            conn.close()
        except:
            pass

def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind((HOST, PORT))
    s.listen()
    print(f"Server listening on {HOST}:{PORT}")
    try:
        while True:
            conn, addr = s.accept()
            threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()
    except KeyboardInterrupt:
        print("Shutting down server.")
    finally:
        s.close()

if __name__ == "__main__":
    main()
