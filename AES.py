from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes


def encrypt_data(data,key):
    if (isinstance(key,str)) : key = key.encode("utf-8")
    if (isinstance(data, str)) : data = data.encode("utf-8")
    cipher = AES.new(key,AES.MODE_ECB)
    ciphertext = cipher.encrypt(pad(data,16))

    return ciphertext

def decrypt_data(data,key):
    print("data : ",data, "key :", key)
    if (isinstance(key,str)) : key = key.encode("utf-8")
    if (isinstance(data, str)) : data = data.encode("utf-8")
    cipher = AES.new(key,AES.MODE_ECB)
    print("SALOPE")
    decrypted = unpad(cipher.decrypt(data),16)
    print("COUCOU2")

    print("decrypted :",decrypted)
    return decrypted

def get_random_key():
    return get_random_bytes(32)


"""
data = 'azertyuiop'
enc_data = encrypt_data(data,'12341234123412341234123412341234')
dec_data = decrypt_data(enc_data,'12341234123412341234123412341234')
print("data", data, "\nenc_data", enc_data, "\ndec_data", dec_data)
"""