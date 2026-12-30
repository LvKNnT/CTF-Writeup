
from pwn import *

connection = remote('titan.picoctf.net', 50039)

# Get the first messages and send encrypt
response = connection.recvuntil(b'decrypt.')
print(response.decode())
payload = b'E' + b'\n'

connection.send(payload)

response = connection.recvuntil(b'keysize):')
print(response.decode())

# We want to encrypt the number 2
payload = b'\x02' + b'\n'
connection.send(payload)
response = connection.recvuntil(b'ciphertext (m ^ e mod n)')
response = connection.recvline()

# We now have 2^e, we want to multiply by m^e (from the file password.enc)
num=int(response.decode())*4228273471152570993857755209040611143227336245190875847649142807501848960847851973658239485570030833999780269457000091948785164374915942471027917017922546

# We now choose to decrypt
response = connection.recvuntil(b'decrypt.')
print(response.decode())
payload = b'D' + b'\n'
connection.send(payload)

# We decrypt 2^e*m^e, which will yield 2*m
response = connection.recvuntil(b'decrypt:')
print(response.decode())
connection.send(str(num)+'\n')

response = connection.recvuntil(b'hex (c ^ d mod n):')
print(response.decode())
response = connection.recvline()
print(response.decode())

# we grab the response, convert it from hexadecimal and divide by 2
num=int(response,16)//2
print(hex(num))

# Now we convert this to ASCII
hex_string=hex(num)[2:] # get rid of 0x
byte_array=bytes.fromhex(hex_string)
print(byte_array.decode('ascii'))

# Close the connection
connection.close()
