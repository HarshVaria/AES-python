from image_stego import embed_message_in_image, extract_message_from_image

if __name__=="__main__":
    cover = "input.png"           
    stego = "stego.png"
    secret = "This message is not so secure..."
    pwd = "top_secret_key"

    print("Embedding...")
    embed_message_in_image(cover, stego, secret, pwd)
    print("Stego image Saved as:", stego)

    print("Extracting...")
    recovered = extract_message_from_image(stego, pwd)
    print("Recovered message:", recovered)