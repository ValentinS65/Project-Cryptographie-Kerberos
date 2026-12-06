from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad


def encrypt_data(data,key):
    cipher = AES.new(key.encode("utf-8"),AES.MODE_ECB)
    ciphertext = cipher.encrypt(pad(data.encode("utf-8"),16))

    return ciphertext

def decrypt_data(data,key):
    cipher = AES.new(key.encode("utf-8"),AES.MODE_ECB)
    decrypted = unpad(cipher.decrypt(data),16)

    return decrypted

"""
data = 'azertyuiop'
enc_data = encrypt_data(data,'12341234123412341234123412341234')
dec_data = decrypt_data(enc_data,'12341234123412341234123412341234')
print("data", data, "\nenc_data", enc_data, "\ndec_data", dec_data)
"""