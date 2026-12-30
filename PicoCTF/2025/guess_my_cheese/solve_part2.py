# The Complete Python Program

from pwn import *
import hashlib

def sha256_hash(text):
    # This function hashes the text and salt into sha256.
    # Returns a dictionary of possible hash-salt pairs.
    hash_dict = {}

    # 2 nibbles of hexadecimal-character is 1-byte length, which is 256 possible values.
    # 0x00, 0x01, 0x02, ... , 0x1a, ..., 0xff.
    for i in range(256):
        # Salt in 1-byte hex value.
        salt_hex = f"{i:02x}"    # hex(i) can't be used here because it must be exactly 1-byte long, e.g. 00 not 0.

        # Hashing salt_hex then text (original text).
        hash = hashlib.sha256((salt_hex + text).encode()).hexdigest()
        hash_dict[hash] = salt_hex

        # Hashing text then salt_hex (original text).
        hash = hashlib.sha256((text + salt_hex).encode()).hexdigest()
        hash_dict[hash] = salt_hex

        # Hashing salt_hex then text with all uppercase text.
        hash = hashlib.sha256((salt_hex + text.upper()).encode()).hexdigest()
        hash_dict[hash] = salt_hex

        # Hashing text then salt_hex with all uppercase text.
        hash = hashlib.sha256((text.upper() + salt_hex).encode()).hexdigest()
        hash_dict[hash] = salt_hex

        # Hashing salt_hex then text with all lowercase text.
        hash = hashlib.sha256((salt_hex + text.lower()).encode()).hexdigest()
        hash_dict[hash] = salt_hex

        # Hashing text then salt_hex with all lowercase text.
        hash = hashlib.sha256((text.lower() + salt_hex).encode()).hexdigest()
        hash_dict[hash] = salt_hex

        
        # Still no luck... Maybe salt is in between letters?
        
        # Hashing with salt in between letters of text (original text).
        for i in range(len(text)-1):
            hash = hashlib.sha256((text[:i+1] + salt_hex + text[i+1:]).encode()).hexdigest()
            hash_dict[hash] = salt_hex

        # Hashing with salt in between letters of text with all uppercase text.
        for i in range(len(text)-1):
            hash = hashlib.sha256((text[:i+1].upper() + salt_hex + text[i+1:].upper()).encode()).hexdigest()
            hash_dict[hash] = salt_hex

        # Hashing with salt in between letters of text with all lowercase text.
        for i in range(len(text)-1):
            hash = hashlib.sha256((text[:i+1].lower() + salt_hex + text[i+1:].lower()).encode()).hexdigest()
            hash_dict[hash] = salt_hex

        
        # Still no luck... Maybe there shouldn't be any spaces in between text?
        
        # Hashing salt_hex then text with no spaces in between text.
        hash = hashlib.sha256((salt_hex + ''.join(text.split())).encode()).hexdigest()
        hash_dict[hash] = salt_hex

        # Hashing text then salt_hex with no spaces in between text.
        hash = hashlib.sha256((''.join(text.split()) + salt_hex).encode()).hexdigest()
        hash_dict[hash] = salt_hex

        # Hashing salt_hex then text with all uppercase text with no spaces in between text.
        hash = hashlib.sha256((salt_hex + ''.join(text.split()).upper()).encode()).hexdigest()
        hash_dict[hash] = salt_hex

        # Hashing text then salt_hex with all uppercase text with no spaces in between text.
        hash = hashlib.sha256((''.join(text.split()).upper() + salt_hex).encode()).hexdigest()
        hash_dict[hash] = salt_hex

        # Hashing salt_hex then text with all lowercase text with no spaces in between text.
        hash = hashlib.sha256((salt_hex + ''.join(text.split()).lower()).encode()).hexdigest()
        hash_dict[hash] = salt_hex

        # Hashing text then salt_hex with all lowercase text with no spaces in between text.
        hash = hashlib.sha256((''.join(text.split()).lower() + salt_hex).encode()).hexdigest()
        hash_dict[hash] = salt_hex

        # Hashing with salt in between letters of text with no spaces in between text.
        for i in range(len(text)-1):
            hash = hashlib.sha256((''.join(text.split())[:i+1] + salt_hex + ''.join(text.split())[i+1:]).encode()).hexdigest()
            hash_dict[hash] = salt_hex

        # Hashing with salt in between letters of text with all uppercase text with no spaces in between text.
        for i in range(len(text)-1):
            hash = hashlib.sha256((''.join(text.split())[:i+1].upper() + salt_hex + ''.join(text.split())[i+1:].upper()).encode()).hexdigest()
            hash_dict[hash] = salt_hex

        # Hashing with salt in between letters of text with all lowercase text with no spaces in between text.
        for i in range(len(text)-1):
            hash = hashlib.sha256((''.join(text.split())[:i+1].lower() + salt_hex + ''.join(text.split())[i+1:].lower()).encode()).hexdigest()
            hash_dict[hash] = salt_hex


        # Still no luck... Maybe salt needs to be in different format then hex string?
        
        # Alternate salt format: byte string format.
        salt_byte = bytes.fromhex(salt_hex)
        
        # Hashing salt_byte then text (original text).
        hash = hashlib.sha256(salt_byte + text.encode()).hexdigest()
        hash_dict[hash] = salt_byte

        # Hashing text then salt_byte (original text).
        hash = hashlib.sha256(text.encode() + salt_byte).hexdigest()
        hash_dict[hash] = salt_byte

        # Hashing salt_byte then text with all uppercase text.
        hash = hashlib.sha256(salt_byte + text.upper().encode()).hexdigest()
        hash_dict[hash] = salt_byte

        # Hashing text then salt_byte with all uppercase text.
        hash = hashlib.sha256(text.upper().encode() + salt_byte).hexdigest()
        hash_dict[hash] = salt_byte

        # Hashing salt_byte then text with all lowercase text.
        hash = hashlib.sha256(salt_byte + text.lower().encode()).hexdigest()
        hash_dict[hash] = salt_byte

        # Hashing text then salt_byte with all lowercase text. The winning hash method.
        hash = hashlib.sha256(text.lower().encode() + salt_byte).hexdigest()
        hash_dict[hash] = salt_byte

        # The given hash was in the format of appended salt_byte with all lowercase text!

    return hash_dict

def main():
    # Defining HOST and PORT of the server.
    HOST = 'verbal-sleep.picoctf.net'
    PORT = 50906

    # Connecting to the server.
    s = remote(HOST, PORT)

    # Getting response after connection made.
    res = s.recvrepeat(timeout=1).decode()
    print(res)

    # Extracting the given hash.
    index_1 = res.find('it:')
    index_2 = res.find('Commands:')
    given_hash = res[index_1+5:index_2-2]
    print("The given hash is:\n" + given_hash)
    print()

    # Reading cheese_list file and extracting it as a list.
    with open('cheese_list.txt', 'r') as f:
        cheese_list = f.read().split('\n')

    # Removing the last blank entry.
    cheese_list = cheese_list[:len(cheese_list)-1]

    # Going through the items in cheese_list and hashing them with sha256_hash() function.
    matched_cheese = None
    for i in cheese_list:
        hashed = sha256_hash(i)
        if given_hash in hashed.keys():
            matched_cheese = i
            salt = hashed[given_hash]
            print("Match found:", i)
            print("Salt:", salt)
            break
        else:
            continue

    #print(hashed)
    
    if matched_cheese is None:
        # Closing connection to server since no match found.
        print("No match found...")
        s.close()
    else:
        # Enter 'g' to guess.
        s.sendline(b'g')
        print("g")
        res = s.recvrepeat(timeout=1).decode()
        print(res)

        # Enter matched cheese type.
        s.sendline(matched_cheese.encode())
        print(matched_cheese)
        res = s.recvrepeat(timeout=1).decode()
        print(res)

        # Enter salt. It seems that program only accepts salt as hex string value.
        # If salt is already in hex string value, then just encode into byte type, then send. 
        # If not, convert to hex string value, then encode into byte type, then send.
        try:
            s.sendline(salt.encode())
            print(salt)
        except AttributeError:
            s.sendline(salt.hex().encode())
            print(salt.hex())
            pass
            
        res = s.recvrepeat(timeout=1).decode()
        print(res)

        # Closing connection to server.
        s.close()

if __name__ == "__main__":
    main()