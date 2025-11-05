from PIL import Image 
# from AES_wrapper import aes_decrypt_message, aes_encrypt_message

def image_to_flat(image_path):
    """
    opens the image and converts it into a flat 1D array
    each pixel has 3 values (R,G,B)
    returns the original PIL image and the flat list
    """
    img = Image.open(image_path).convert('RGB')
    pixels = list(img.getdata())          # [(R,G,B), (R,G,B), ...]
    flat = [v for p in pixels for v in p] # [R,G,B,R,G,B,...]
    return img, flat


def flat_to_image(flat, img):
    """
    converts the flat list back into an image
    reads values in groups of 3 as (R,G,B)
    returns a new PIL image
    """
    w, h = img.size
    new_pixels = [tuple(flat[i:i+3]) for i in range(0, len(flat), 3)]
    out = Image.new('RGB', (w, h))
    out.putdata(new_pixels)
    return out


def embed_data_in_image(cover_path, out_path, data_bytes):
    """
    takes the encrypted data (bytes),
    adds a 4 byte header with data length,
    converts to bits and stores each bit in LSB of pixels,
    saves the new image to out_path
    """
    img, flat = image_to_flat(cover_path)
    capacity = len(flat)  # number of LSBs we can use

    header = len(data_bytes).to_bytes(4, 'big')  # 4 byte length prefix
    bit_stream = ''.join(format(b, '08b') for b in (header + data_bytes))

    if len(bit_stream) > capacity:
        raise ValueError("data too large for this image")

    for i, bit in enumerate(bit_stream):
        flat[i] = (flat[i] & ~1) | int(bit)

    stego = flat_to_image(flat, img)
    stego.save(out_path)
    return True


def extract_data_from_image(stego_path):
    """
    reads LSBs from the image,
    first 32 bits give the length (in bytes),
    then reads that many bytes and returns them
    """
    img, flat = image_to_flat(stego_path)

    header_bits = ''.join(str(flat[i] & 1) for i in range(32))
    data_len = int(header_bits, 2)
    total_bits = 32 + data_len * 8

    if total_bits > len(flat):
        raise ValueError("stego image does not have enough data")

    data_bits = ''.join(str(flat[i] & 1) for i in range(32, 32 + data_len * 8))
    data_bytes = int(data_bits, 2).to_bytes(data_len, 'big') if data_bits else b''
    return data_bytes


def embed_message_in_image(cover_path, out_path, message, password):
    """
    encrypts the message using AES,
    embeds the encrypted bytes into the image using LSB,
    saves the final image
    """
    from AES_wrapper import aes_encrypt_message
    data = aes_encrypt_message(message, password)   # iv + ciphertext (bytes)
    embed_data_in_image(cover_path, out_path, data)
    return True


def extract_message_from_image(stego_path, password):
    """
    extracts the encrypted bytes from the stego image,
    decrypts using AES and returns the original message string
    """
    from AES_wrapper import aes_decrypt_message
    data = extract_data_from_image(stego_path)
    msg = aes_decrypt_message(data, password)
    return msg


# # Test: AES + LSB end-to-end
# cover = "input.png"           # keep a PNG in same folder
# stego = "stego.png"
# secret = "Hello Harsh! AES + LSB works."
# pwd = "pdeu_secure_key"

# print("[+] Embedding...")
# embed_message_in_image(cover, stego, secret, pwd)
# print("[+] Done. Saved as:", stego)

# print("[+] Extracting...")
# recovered = extract_message_from_image(stego, pwd)
# print("[+] Recovered:", recovered)