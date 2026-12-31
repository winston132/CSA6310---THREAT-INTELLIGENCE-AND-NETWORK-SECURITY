# VPN Tunnel Confidentiality Demo using a Simple Symmetric Stream Cipher (Python IDLE)
# Educational stand-in only — real VPNs use AES-GCM or ChaCha20-Poly1305 (IPsec/WireGuard)

def stream_cipher(data_bytes, key_bytes):
    """XOR each byte with the repeating key stream (symmetric encrypt/decrypt)."""
    return bytes(b ^ key_bytes[i % len(key_bytes)] for i, b in enumerate(data_bytes))

# --- Main Program ---
message = input("Enter secret message to send through VPN: ")
shared_key = input("Enter shared VPN tunnel key: ")
wrong_key = input("Enter an attacker's guessed key: ")

key_bytes = shared_key.encode("utf-8")
wrong_bytes = wrong_key.encode("utf-8")

# 1. Sender encrypts plaintext before it enters the tunnel
ciphertext = stream_cipher(message.encode("utf-8"), key_bytes)

# 2. Attacker intercepts packet in transit
print("\n--- Packet Captured in Transit (No Key) ---")
print(f"Hex Ciphertext : {ciphertext.hex()}")
print(f"As Text (Lossy): {ciphertext.decode('utf-8', errors='replace')}")

# 3. Attacker tries decrypting with the wrong key
attacker_attempt = stream_cipher(ciphertext, wrong_bytes)
print("\n--- Attacker Decryption Attempt (Wrong Key) ---")
print(f"Result         : {attacker_attempt.decode('utf-8', errors='replace')}")

# 4. Receiver decrypts with the correct shared key
decrypted = stream_cipher(ciphertext, key_bytes).decode("utf-8")
print("\n--- VPN Receiver Decryption (Shared Key) ---")
print(f"Recovered Text : {decrypted}")
print(f"Match Original : {decrypted == message}")
