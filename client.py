# client.py
import socket
import threading
from rsa_utils import rsa_encrypt_bytes, rsa_decrypt_base64
from crypto_utils import generate_aes_key, encrypt, decrypt
import time

HOST = '127.0.0.1'
PORT = 5555

SESSION_KEY = None
AES_READY = False

def receiver_thread(sock):
    global SESSION_KEY, AES_READY
    while True:
        try:
            data = sock.recv(16384)
            if not data:
                print("Server closed connection.")
                break
            text = data.decode(errors='ignore').strip()
            if not text:
                continue

            # Handle AESKEY:<username>:<b64>
            if text.startswith("AESKEY:"):
                try:
                    _, sender, enc_b64 = text.split(":", 2)
                except ValueError:
                    continue
                # decrypt AES key with RSA private
                try:
                    key_bytes = rsa_decrypt_base64(enc_b64)
                    # We set SESSION_KEY to the latest received key for simplicity (shared mode)
                    SESSION_KEY = key_bytes
                    AES_READY = True
                    print(f"\n[✓] Received AES key from {sender}. Secure chat enabled.\n")
                except Exception as e:
                    print("Failed to decrypt AES key:", e)
                continue

            # Handle MSG:<username>:<payload>
            if text.startswith("MSG:"):
                try:
                    _, sender, payload = text.split(":", 2)
                except ValueError:
                    continue
                if AES_READY and SESSION_KEY:
                    try:
                        pt = decrypt(payload, SESSION_KEY)
                        print(f"{sender}: {pt}")
                    except Exception as e:
                        print(f"{sender}: <decryption failed: {e}>")
                else:
                    # No AES key yet; show raw payload
                    print(f"{sender}: {payload}")
                continue

            # Unexpected format: print raw
            print("RAW:", text)

        except Exception as e:
            print("Receive error:", e)
            break

def main():
    global SESSION_KEY, AES_READY
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((HOST, PORT))
    print("Connected to server.")

    # --- Login ---
    username = input("Username: ").strip()
    password = input("Password: ").strip()
    login_str = f"LOGIN {username} {password}"
    sock.send(login_str.encode())
    resp = sock.recv(1024).decode(errors='ignore').strip()
    if resp != "LOGIN_SUCCESS":
        print("Login failed. Incorrect username or password.")

        sock.close()
        return
    print("Login successful!")

    # Start receiver thread
    threading.Thread(target=receiver_thread, args=(sock,), daemon=True).start()

    # Generate AES key, encrypt with RSA public, and send as AESKEY:
    SESSION_KEY = generate_aes_key()
    enc_b64 = rsa_encrypt_bytes(SESSION_KEY)
    # Send AES key to server (server will broadcast to others)
    sock.send(f"AESKEY:{enc_b64}".encode())
    AES_READY = True
    print("[✓] AES session key generated and sent to group. You can start chatting.")

    # Chat loop
    try:
        while True:
            msg = input()
            if not msg:
                continue
            if AES_READY and SESSION_KEY:
                payload = encrypt(msg, SESSION_KEY)
                sock.send(payload.encode())
            else:
                sock.send(msg.encode())
    except KeyboardInterrupt:
        print("Exiting.")
    finally:
        sock.close()

if __name__ == "__main__":
    main()
