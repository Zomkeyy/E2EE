# client_gui.py
import socket
import threading
import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox

# Import your existing encryption helpers
from rsa_utils import rsa_encrypt_bytes, rsa_decrypt_base64
from crypto_utils import generate_aes_key, encrypt, decrypt

HOST = "127.0.0.1"   # server address
PORT = 5555          # server port (use same as your server)

# Global session key vars
SESSION_KEY = None
AES_READY = False

class ChatGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Secure Chat")
        self.root.geometry("800x600")
        self.root.minsize(700, 500)

        # Networking
        self.sock = None
        self.running = False
        self.username = None

        # Build UI
        self.build_ui()

    def build_ui(self):
        # Top frame for (login OR status)
        self.topframe = ttk.Frame(self.root, padding=(10, 6))
        self.topframe.pack(side="top", fill="x")

        # Login widgets (placed inside topframe)
        ttk.Label(self.topframe, text="Username:").pack(side="left")
        self.username_var = tk.StringVar()
        self.username_entry = ttk.Entry(self.topframe, width=16, textvariable=self.username_var)
        self.username_entry.pack(side="left", padx=(4, 12))

        ttk.Label(self.topframe, text="Password:").pack(side="left")
        self.password_var = tk.StringVar()
        self.password_entry = ttk.Entry(self.topframe, width=16, show="*", textvariable=self.password_var)
        self.password_entry.pack(side="left", padx=(4, 8))

        self.login_btn = ttk.Button(self.topframe, text="Login", command=self.on_login)
        self.login_btn.pack(side="left", padx=(6, 4))

        self.logout_btn = ttk.Button(self.topframe, text="Logout", command=self.on_logout)
        self.logout_btn.pack(side="left", padx=(6,4))
        self.logout_btn.config(state="disabled")

        # Status label
        self.status_var = tk.StringVar(value="Not connected")
        self.status_label = ttk.Label(self.topframe, textvariable=self.status_var)
        self.status_label.pack(side="right")

        # Main chat area
        self.chat_frame = ttk.Frame(self.root, padding=(10,6))
        self.chat_frame.pack(side="top", fill="both", expand=True)

        # ScrolledText for messages
        self.chat_box = scrolledtext.ScrolledText(self.chat_frame, wrap="word", state="disabled", font=("Arial", 11))
        self.chat_box.pack(fill="both", expand=True, padx=4, pady=4)

        # Entry + send
        bottom = ttk.Frame(self.root, padding=(10,6))
        bottom.pack(side="bottom", fill="x")

        self.msg_var = tk.StringVar()
        self.msg_entry = ttk.Entry(bottom, textvariable=self.msg_var)
        self.msg_entry.pack(side="left", fill="x", expand=True, padx=(0,8))
        self.msg_entry.bind("<Return>", lambda e: self.send_message())

        self.send_btn = ttk.Button(bottom, text="Send", command=self.send_message)
        self.send_btn.pack(side="right")

        # Initially disable chat controls until logged in
        self.set_chat_enabled(False)

    def set_chat_enabled(self, enabled: bool):
        state = "normal" if enabled else "disabled"
        self.msg_entry.config(state=state)
        self.send_btn.config(state=state)
        if enabled:
            self.logout_btn.config(state="normal")
            self.login_btn.config(state="disabled")
        else:
            self.logout_btn.config(state="disabled")
            self.login_btn.config(state="normal")

    def append_chat(self, text: str, tag: str = None):
        self.chat_box.config(state="normal")
        self.chat_box.insert("end", text + "\n")
        if tag:
            try:
                self.chat_box.tag_add(tag, "end-2l", "end-1l")
            except:
                pass
        self.chat_box.see("end")
        self.chat_box.config(state="disabled")

    def on_login(self):
        username = self.username_var.get().strip()
        password = self.password_var.get().strip()
        if not username or not password:
            messagebox.showwarning("Login", "Please enter username and password")
            return

        # Connect socket
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.sock.connect((HOST, PORT))
        except Exception as e:
            messagebox.showerror("Connection Error", f"Cannot connect to server: {e}")
            return

        # Send login string and wait response
        try:
            login_str = f"LOGIN {username} {password}"
            self.sock.send(login_str.encode())
            resp = self.sock.recv(1024).decode(errors='ignore').strip()
        except Exception as e:
            messagebox.showerror("Network Error", f"Failed during login: {e}")
            self.sock.close()
            return

        if resp != "LOGIN_SUCCESS":
            messagebox.showerror("Login Failed", "Incorrect username or password")
            self.sock.close()
            self.sock = None
            return

        # Login succeeded
        self.username = username
        self.status_var.set(f"Logged in as: {username}")
        self.set_chat_enabled(True)
        self.append_chat(f"[System] Logged in as {username}")

        # Generate AES key, RSA-encrypt & send to server (so other clients can get it)
        global SESSION_KEY, AES_READY
        SESSION_KEY = generate_aes_key()
        try:
            enc_b64 = rsa_encrypt_bytes(SESSION_KEY)
            self.sock.send(f"AESKEY:{enc_b64}".encode())
            AES_READY = True
            self.append_chat("[System] AES session key sent (secure chat enabled)")
        except Exception as e:
            self.append_chat(f"[System] Failed to send AES key: {e}")

        # Start receiving thread
        self.running = True
        t = threading.Thread(target=self.receive_thread, daemon=True)
        t.start()

    def on_logout(self):
        self.running = False
        if self.sock:
            try:
                self.sock.close()
            except:
                pass
            self.sock = None
        self.username = None
        self.set_chat_enabled(False)
        self.status_var.set("Not connected")
        self.append_chat("[System] Logged out")

    def send_message(self):
        global SESSION_KEY, AES_READY
        if not self.sock:
            messagebox.showwarning("Not connected", "You are not connected to the server.")
            return
        msg = self.msg_var.get().strip()
        if not msg:
            return

        try:
            if AES_READY and SESSION_KEY:
                payload = encrypt(msg, SESSION_KEY)
                self.sock.send(payload.encode())
            else:
                # fallback plain send (should not happen normally)
                self.sock.send(msg.encode())
            self.append_chat(f"You: {msg}")
            self.msg_var.set("")
        except Exception as e:
            self.append_chat(f"[System] Failed to send message: {e}")

    def receive_thread(self):
        global SESSION_KEY, AES_READY
        sock = self.sock
        while self.running and sock:
            try:
                data = sock.recv(16384)
                if not data:
                    self.append_chat("[System] Server closed connection.")
                    break
                text = data.decode(errors='ignore').strip()
                if not text:
                    continue

                # AESKEY:username:payload
                if text.startswith("AESKEY:"):
                    try:
                        _, sender, enc_b64 = text.split(":", 2)
                    except ValueError:
                        continue
                    try:
                        key_bytes = rsa_decrypt_base64(enc_b64)
                        SESSION_KEY = key_bytes
                        AES_READY = True
                        self.append_chat(f"[System] Received AES key from {sender}. Secure chat enabled.")
                    except Exception as e:
                        self.append_chat(f"[System] Failed to decrypt AES key: {e}")
                    continue

                # MSG:username:payload
                if text.startswith("MSG:"):
                    try:
                        _, sender, payload = text.split(":", 2)
                    except ValueError:
                        continue
                    if AES_READY and SESSION_KEY:
                        try:
                            pt = decrypt(payload, SESSION_KEY)
                            self.append_chat(f"{sender}: {pt}")
                        except Exception as e:
                            self.append_chat(f"{sender}: <decryption failed: {e}>")
                    else:
                        self.append_chat(f"{sender}: {payload}")
                    continue

                # Fallback raw
                self.append_chat("[RAW] " + text)

            except Exception as e:
                # If error occurs, print it and break loop
                self.append_chat(f"[System] Receive error: {e}")
                break

        # cleanup when loop exits
        try:
            if sock:
                sock.close()
        except:
            pass
        self.running = False
        self.set_chat_enabled(False)
        self.status_var.set("Not connected")

def main():
    root = tk.Tk()
    style = ttk.Style(root)
    style.theme_use('clam')
    app = ChatGUI(root)
    root.protocol("WM_DELETE_WINDOW", app.on_logout)
    root.mainloop()

if __name__ == "__main__":
    main()
