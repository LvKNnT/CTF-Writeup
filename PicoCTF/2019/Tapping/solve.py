import socket
import sys

# Tapping: "tapping coming in from the wires" -> the service streams the flag as
# International Morse code, letters separated by spaces. Decode straight through.
HOST, PORT = (sys.argv[1], int(sys.argv[2])) if len(sys.argv) > 2 else ("xebec.cylabacademy.net", 12362)

MORSE = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F",
    "--.": "G", "....": "H", "..": "I", ".---": "J", "-.-": "K", ".-..": "L",
    "--": "M", "-.": "N", "---": "O", ".--.": "P", "--.-": "Q", ".-.": "R",
    "...": "S", "-": "T", "..-": "U", "...-": "V", ".--": "W", "-..-": "X",
    "-.--": "Y", "--..": "Z", "-----": "0", ".----": "1", "..---": "2",
    "...--": "3", "....-": "4", ".....": "5", "-....": "6", "--...": "7",
    "---..": "8", "----.": "9",
}


def decode(line):
    out = []
    for tok in line.split():
        out.append("{" if tok == "{" else "}" if tok == "}" else MORSE.get(tok, "?"))
    return "".join(out)


def main():
    s = socket.create_connection((HOST, PORT), timeout=10)
    s.settimeout(6)
    buf = b""
    try:
        while b"}" not in buf:
            x = s.recv(4096)
            if not x:
                break
            buf += x
    except socket.timeout:
        pass
    s.close()
    print(decode(buf.decode(errors="replace")))


if __name__ == "__main__":
    main()
