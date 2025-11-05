from Crypto.Hash import SHA256

# from AES_core import encrypt_block, decrypt_block, SBOX

def password_to_key(password):
    """
    converts the password into AES key using SHA256
    SHA256 gives 32 bytes output
    we take first 16 bytes for AES-128 key
    """
    hash_obj = SHA256.new(password.encode())
    digest = hash_obj.digest()
    return digest[:16]   # first 16 bytes only


def pkcs7_pad(data):
    """
    adds padding so length becomes multiple of 16
    padding value equals how many bytes are added
    """
    pad_len = 16 - (len(data) % 16)
    return data + bytes([pad_len]) * pad_len


def pkcs7_unpad(padded):
    """
    removes PKCS7 padding used earlier
    last byte tells us how many bytes to remove
    """
    pad_len = padded[-1]
    return padded[:-pad_len]


# RCON values used in AES key expansion
RCON = [0x00,0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1B,0x36]


def _rot_word(w):
    """
    rotates a 4 byte word left by 1 byte
    helper in key expansion
    """
    return w[1:] + w[:1]


def _sub_word(w):
    """
    applies SBOX to each byte of the word
    """
    from AES_core import SBOX
    return bytes([SBOX[b] for b in w])


def key_expansion(key):
    """
    expands 16 byte key into 176 bytes (44 words)
    AES needs separate round key for each round
    """
    w = []
    for i in range(4):
        w.append(bytes([key[4*i], key[4*i+1], key[4*i+2], key[4*i+3]]))

    for i in range(4, 44):
        temp = w[i-1]
        if i % 4 == 0:
            temp = _rot_word(temp)
            temp = _sub_word(temp)
            temp = bytes([temp[0] ^ RCON[i//4], temp[1], temp[2], temp[3]])

        new = bytes([w[i-4][j] ^ temp[j] for j in range(4)])
        w.append(new)

    expanded = b''
    for word in w:
        expanded += word
    return expanded


def get_round_key(expanded, r):
    """
    gets a 16 byte round key from expanded key
    r = round number from 0 to 10
    """
    start = r * 16
    return expanded[start:start+16]


def _xor_bytes(a, b):
    """
    XOR two 16 byte blocks
    used in CBC process
    """
    return bytes([a[i] ^ b[i] for i in range(16)])


def _simple_iv(key):
    """
    makes a simple 16 byte IV from key
    not secure, only for learning
    """
    iv = []
    seed = sum(key)
    for i in range(16):
        seed = (seed * 13 + 7) % 256
        iv.append(seed)
    return bytes(iv)


def aes_encrypt_cbc(padded, key):
    """
    CBC mode encryption
    IV is XORed with first block
    then each block XORed with previous ciphertext block
    """
    from AES_core import encrypt_block
    expanded = key_expansion(key)
    iv = _simple_iv(key)
    prev = iv
    cipher = b''

    for i in range(0, len(padded), 16):
        block = padded[i:i+16]
        x = _xor_bytes(block, prev)
        c = encrypt_block(x, expanded)
        cipher += c
        prev = c

    return iv + cipher


def aes_decrypt_cbc(iv_cipher, key):
    """
    CBC decryption
    reverse of encryption logic
    """
    from AES_core import decrypt_block
    expanded = key_expansion(key)
    iv = iv_cipher[:16]
    data = iv_cipher[16:]
    prev = iv
    plain = b''

    for i in range(0, len(data), 16):
        c = data[i:i+16]
        x = decrypt_block(c, expanded)
        p = _xor_bytes(x, prev)
        plain += p
        prev = c

    return plain


def aes_encrypt_message(message, password):
    """
    converts message to bytes
    pads it
    creates AES key from password
    returns iv + encrypted data
    """
    data = message.encode()
    padded = pkcs7_pad(data)
    key = password_to_key(password)
    return aes_encrypt_cbc(padded, key)


def aes_decrypt_message(ciphertext, password):
    """
    decrypts iv + ciphertext using AES key
    removes padding
    returns the original message
    """
    key = password_to_key(password)
    padded = aes_decrypt_cbc(ciphertext, key)
    data = pkcs7_unpad(padded)
    return data.decode()


# # Test AES encryption/decryption
# msg = "Hello Harsh!"
# pwd = "pdeu123"
# encrypted = aes_encrypt_message(msg, pwd)
# print("Encrypted:", encrypted)
# decrypted = aes_decrypt_message(encrypted, pwd)
# print("Decrypted:", decrypted)
