from pwn import *
from Crypto.Util.number import long_to_bytes

HOST = 'mercury.picoctf.net'
PORT = 30048

connection = remote(HOST, PORT)

# Receive the initial prompt
response = connection.recvline()
print(response.decode())
response = connection.recvline()
print(response.decode())
response = connection.recvline()
print(response.decode())
response = connection.recvline()
print(response.decode())
# response = connection.recvline()
# print(response.decode())


# get n, e, c from the challenge
response = connection.recvline()
n_line = response.decode().split(':')[1]
n = int(n_line)
response = connection.recvline()
e_line = response.decode().split(':')[1]
e = int(e_line)
response = connection.recvline()
c_line = response.decode().split(':')[1]
c = int(c_line)

# send output
sol = c + n
connection.sendline(str(sol).encode())
print(str(sol))

# get output
response = connection.recvline_contains(b':')
print(response.decode())
p_line = response.decode().split(':')[2]
p = int(p_line)

print("p:", p)
print("long_to_bytes(p):", long_to_bytes(p))

# close connection
connection.close()