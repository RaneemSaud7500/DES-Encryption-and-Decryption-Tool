
import tkinter as tk
from tkinter import messagebox, filedialog
import base64

IP = [58, 50, 42, 34, 26, 18, 10, 2,
      60, 52, 44, 36, 28, 20, 12, 4,
      62, 54, 46, 38, 30, 22, 14, 6,
      64, 56, 48, 40, 32, 24, 16, 8,
      57, 49, 41, 33, 25, 17, 9, 1,
      59, 51, 43, 35, 27, 19, 11, 3,
      61, 53, 45, 37, 29, 21, 13, 5,
      63, 55, 47, 39, 31, 23, 15, 7]

FP = [40, 8, 48, 16, 56, 24, 64, 32,
      39, 7, 47, 15, 55, 23, 63, 31,
      38, 6, 46, 14, 54, 22, 62, 30,
      37, 5, 45, 13, 53, 21, 61, 29,
      36, 4, 44, 12, 52, 20, 60, 28,
      35, 3, 43, 11, 51, 19, 59, 27,
      34, 2, 42, 10, 50, 18, 58, 26,
      33, 1, 41, 9, 49, 17, 57, 25]

E = [32, 1, 2, 3, 4, 5,
     4, 5, 6, 7, 8, 9,
     8, 9, 10, 11, 12, 13,
     12, 13, 14, 15, 16, 17,
     16, 17, 18, 19, 20, 21,
     20, 21, 22, 23, 24, 25,
     24, 25, 26, 27, 28, 29,
     28, 29, 30, 31, 32, 1]

P = [16, 7, 20, 21,
     29, 12, 28, 17,
     1, 15, 23, 26,
     5, 18, 31, 10,
     2, 8, 24, 14,
     32, 27, 3, 9,
     19, 13, 30, 6,
     22, 11, 4, 25]

S_BOX = [
    [[14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
     [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
     [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
     [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13]
     ],
] * 8

def string_to_bin(s):
    return ''.join(format(ord(c), '08b') for c in s)

def bin_to_string(b):
    return ''.join(chr(int(b[i:i+8], 2)) for i in range(0, len(b), 8))

def bin_to_base64(b):
    byte_data = int(b, 2).to_bytes((len(b) + 7) // 8, byteorder='big')
    return base64.b64encode(byte_data).decode()

def base64_to_bin(s):
    byte_data = base64.b64decode(s.encode())
    return ''.join(format(byte, '08b') for byte in byte_data)

def permute(block, table):
    return ''.join(block[i - 1] for i in table)

def xor(a, b):
    return ''.join('0' if i == j else '1' for i, j in zip(a, b))

def sbox_substitution(bits):
    result = ''
    for i in range(8):
        block = bits[i*6:(i+1)*6]
        row = int(block[0] + block[5], 2)
        col = int(block[1:5], 2)
        val = S_BOX[i][row][col]
        result += format(val, '04b')
    return result

def f_function(right, key):
    expanded = permute(right, E)
    xored = xor(expanded, key)
    sboxed = sbox_substitution(xored)
    return permute(sboxed, P)

def des_encrypt(plaintext_bin, key_bin):
    block = permute(plaintext_bin, IP)
    left, right = block[:32], block[32:]
    for _ in range(16):
        temp = right
        right = xor(left, f_function(right, key_bin))
        left = temp
    combined = right + left
    return permute(combined, FP)

def des_decrypt(ciphertext_bin, key_bin):
    block = permute(ciphertext_bin, IP)
    left, right = block[:32], block[32:]
    for _ in range(16):
        temp = right
        right = xor(left, f_function(right, key_bin))
        left = temp
    combined = right + left
    return permute(combined, FP)

def gui():
    def encrypt_action():
        text = entry_plain.get()
        if not text:
            return
        key = "101010101011101100001001000111110011001101110011"
        plaintext_bin = string_to_bin(text).ljust(64, '0')
        cipher_bin = des_encrypt(plaintext_bin, key)
        cipher_base64 = bin_to_base64(cipher_bin)
        entry_cipher.delete(0, tk.END)
        entry_cipher.insert(0, cipher_base64)

    def decrypt_action():
        cipher_base64 = entry_cipher.get()
        if not cipher_base64:
            return
        key = "101010101011101100001001000111110011001101110011"
        cipher_bin = base64_to_bin(cipher_base64)
        decrypted_bin = des_decrypt(cipher_bin, key)
        decrypted_text = bin_to_string(decrypted_bin)
        entry_decrypted.delete(0, tk.END)
        entry_decrypted.insert(0, decrypted_text.strip('\x00'))

    def save_to_file():
        cipher_text = entry_cipher.get()
        if not cipher_text:
            return
        file_path = filedialog.asksaveasfilename(defaultextension=".txt")
        if file_path:
            with open(file_path, "w") as file:
                file.write(cipher_text)
            messagebox.showinfo("Saved", "Encrypted text saved successfully.")

    root = tk.Tk()
    root.title("DES Encryption and Decryption")

    window_width = 700
    window_height = 250
    screen_width = root.winfo_screenwidth()
    screen_height = root.winfo_screenheight()
    x_cordinate = int((screen_width/2) - (window_width/2))
    y_cordinate = int((screen_height/2) - (window_height/2))
    root.geometry(f"{window_width}x{window_height}+{x_cordinate}+{y_cordinate}")

    tk.Label(root, text="Plain Text:").grid(row=0, column=0, padx=10, pady=10)
    entry_plain = tk.Entry(root, width=80)
    entry_plain.grid(row=0, column=1)

    tk.Label(root, text="Encrypted (Base64):").grid(row=1, column=0, padx=10, pady=10)
    entry_cipher = tk.Entry(root, width=80)
    entry_cipher.grid(row=1, column=1)

    tk.Label(root, text="Decrypted Text:").grid(row=2, column=0, padx=10, pady=10)
    entry_decrypted = tk.Entry(root, width=80)
    entry_decrypted.grid(row=2, column=1)

    tk.Button(root, text="Encrypt", command=encrypt_action).grid(row=3, column=0, pady=10)
    tk.Button(root, text="Decrypt", command=decrypt_action).grid(row=3, column=1, sticky='w', pady=10)
    tk.Button(root, text="Save to File", command=save_to_file).grid(row=4, column=0, columnspan=2)

    root.mainloop()

gui()
