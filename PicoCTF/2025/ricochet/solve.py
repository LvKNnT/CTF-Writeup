import json, os, sys, time
import monocypher
import crypto
import fastclient as rclient

ROBOT, CTRL, CTRL_NEW, FAKEBOT = 0x20, 0x10, 0x11, 0x30
CYCLE = ["east", "south", "west", "north"]
# flag path that STOPS on (4,8): S,E,N,W,S,E,N,E,S
PATH   = ["south","east","north","west","south","east","north","east","south"]
NONCES = [3, 9, 15, 21, 27, 33, 39, 41, 43]   # controller/robot nonce for each path move

def inner(enc, k):
    try: return json.loads(bytes(crypto.decrypt(enc, k)).decode())
    except Exception: return None
def reenc(o, k): return crypto.encrypt(json.dumps(o), k)

class Solver:
    def __init__(self):
        self.kR = None; self.kC = None
        self.priv_R = os.urandom(32); self.priv_C = os.urandom(32)
        self.GM = {}; self.EMPTY = {}; self.MOVE = {}

    def pub(self, p): return monocypher.compute_key_exchange_public_key(p).hex()
    def tx(self, m):
        try: rclient.tx(m)
        except Exception as e: print("tx err", e, flush=True)
    def rx(self):
        try: return rclient.rx()
        except Exception: return []
    def toR(self, mt, o): self.tx({"msg_type": mt, "src": CTRL, "dst": ROBOT, "encrypted": reenc(o, self.kR)})
    def toC(self, mt, o): self.tx({"msg_type": mt, "src": FAKEBOT, "dst": CTRL_NEW, "encrypted": reenc(o, self.kC)})
    def start(self): rclient.stop(); time.sleep(0.4); self.rx(); rclient.start()

    # ---------- setup ----------
    def setup(self):
        rclient.stop(); time.sleep(0.5); self.rx()
        self.tx({"msg_type": "set_addr", "src": FAKEBOT, "dst": CTRL, "new_addr": CTRL_NEW})
        time.sleep(0.4); self.rx()
        for _ in range(100):
            self.tx({"msg_type": "key_exchange", "src": FAKEBOT, "dst": CTRL_NEW, "key": self.pub(self.priv_C)})
            time.sleep(0.08)
            for m in self.rx():
                if m.get("msg_type") == "ack_key_exchange" and int(m.get("dst", -1)) == FAKEBOT:
                    self.kC = monocypher.key_exchange(self.priv_C, bytes.fromhex(m["key"]))
            if self.kC: break
        print("[setup] controller DH:", self.kC is not None, flush=True)

    # ---------- run 1: faithful relay -> GM[0..38], EMPTY[0..39], MOVE[1..39]; controller -> nonce 40, counter 20 ----------
    def collect(self):
        self.start()
        t0 = time.time()
        while time.time() - t0 < 160:
            for m in self.rx(): self._faithful(m)
            if "39" in self.MOVE: break
            time.sleep(0.01)
        print("[collect] GM", sorted(int(x) for x in self.GM),
              "\n          MOVE", {int(x): self.MOVE[x]["message"] for x in sorted(self.MOVE, key=int)},
              "\n          EMPTY", sorted(int(x) for x in self.EMPTY), flush=True)

    def _faithful(self, m):
        mt, src = m.get("msg_type"), int(m.get("src", -1))
        if src in (CTRL, FAKEBOT) or mt == "debug": return
        if mt == "validate":
            self.tx({"msg_type": "validate", "src": FAKEBOT, "dst": CTRL_NEW, "challenge": m["challenge"]}); return
        if mt == "ack_validate":
            self.tx({"msg_type": "ack_validate", "src": CTRL, "dst": ROBOT, "response": m["response"]}); return
        if mt == "key_exchange":
            self.kR = monocypher.key_exchange(self.priv_R, bytes.fromhex(m["key"]))
            self.tx({"msg_type": "ack_key_exchange", "src": CTRL, "dst": ROBOT, "key": self.pub(self.priv_R)}); return
        if mt == "secure_data":
            o = inner(m["encrypted"], self.kR); self.GM[str(o["nonce"])] = o; self.toC("secure_data", o)
        elif mt == "secure_data_ack":
            o = inner(m["encrypted"], self.kC); self.EMPTY[str(o["nonce"])] = o; self.toR("secure_data_ack", o)
        elif mt == "secure_data_request":
            o = inner(m["encrypted"], self.kR); self.EMPTY[str(o["nonce"])] = o; self.toC("secure_data_request", o)
        elif mt == "secure_data_response":
            o = inner(m["encrypted"], self.kC)
            if o["message"]: self.MOVE[str(o["nonce"])] = o
            else: self.EMPTY[str(o["nonce"])] = o
            self.toR("secure_data_response", o)

    # ---------- run 2: fresh robot, controller still at nonce 40 / counter 20.
    # Pad the robot 0->40 using stored blobs (faking the controller), THEN relay its
    # next iterations to the real controller which emits east@41, south@43. ----------
    def harvest(self):
        """controller resets nonce->0 on /start but keeps its move-counter (~20, =0 mod4 -> east next).
        Drive the controller 0->40 with empty no-ops (counter unchanged), pad a fresh robot to 40,
        then relay gm@40/gm@42 so the controller emits east@41 and south@43."""
        self.kR = None
        self.start()
        rq = []   # buffered robot messages seen while driving the controller
        # 1) robot handshake: relay validate to controller, give robot kR. robot then parks at gm@0.
        t0 = time.time()
        while self.kR is None and time.time() - t0 < 14:
            for m in self.rx():
                src = int(m.get("src", -1)); mt = m.get("msg_type")
                if src == ROBOT and mt == "validate":
                    self.tx({"msg_type": "validate", "src": FAKEBOT, "dst": CTRL_NEW, "challenge": m["challenge"]})
                elif src == ROBOT and mt == "key_exchange":
                    self.kR = monocypher.key_exchange(self.priv_R, bytes.fromhex(m["key"]))
                    self.tx({"msg_type": "ack_key_exchange", "src": CTRL, "dst": ROBOT, "key": self.pub(self.priv_R)})
                elif src == CTRL_NEW and mt == "ack_validate":
                    self.tx({"msg_type": "ack_validate", "src": CTRL, "dst": ROBOT, "response": m["response"]})
            time.sleep(0.02)
        if self.kR is None:
            print("  [harvest] robot handshake failed", flush=True); return False
        # 2) drive the controller 0 -> 40 with stored empty secure_data (move-counter unchanged),
        #    INTERLEAVED with servicing the robot so it never times out while we drive.
        cdrive = [0]; awaiting = [False]; held = []   # controller-drive state; robot gm>=40 held until drive done
        def handle_robot(m):
            mt = m.get("msg_type")
            if mt == "secure_data":
                o = inner(m["encrypted"], self.kR); n = o["nonce"]
                if n < 40:
                    self.toR("secure_data_ack", self.EMPTY[str(n)])              # fake-ack while padding
                elif cdrive[0] >= 40:
                    print("  [harvest] relay gm@%d -> controller" % n, flush=True)
                    self.toC("secure_data", o)                                   # controller ready
                else:
                    held.append(m)                                               # hold until controller parked
            elif mt == "secure_data_request":
                o = inner(m["encrypted"], self.kR); n = o["nonce"]; self.EMPTY[str(n)] = o
                if n < 39:
                    self.toR("secure_data_response", self.EMPTY[str(n)])
                elif n == 39:
                    self.toR("secure_data_response", self.MOVE["39"])            # push robot to nonce 40
                else:
                    self.toC("secure_data_request", o)
        for m in rq: handle_robot(m)
        t0 = time.time()
        while time.time() - t0 < 120:
            if cdrive[0] < 40 and not awaiting[0]:
                self.toC("secure_data", self.EMPTY[str(cdrive[0])]); awaiting[0] = True
            for m in self.rx():
                src = int(m.get("src", -1)); mt = m.get("msg_type")
                if src == ROBOT:
                    handle_robot(m)
                elif src == CTRL_NEW:
                    if mt == "debug":
                        print("  [harvest] CTRL debug:", m.get("message"), flush=True)
                    elif mt == "secure_data_ack":
                        o = inner(m["encrypted"], self.kC)
                        if o is None: continue
                        if cdrive[0] < 40 and o["nonce"] == cdrive[0]:            # drive ack
                            self.EMPTY[str(o["nonce"])] = o; cdrive[0] += 1; awaiting[0] = False
                            if cdrive[0] == 40:
                                print("  [harvest] controller parked at 40; releasing held gm", flush=True)
                                for hm in held: handle_robot(hm)
                                held.clear()
                        else:                                                    # ack of a relayed robot gm
                            self.EMPTY[str(o["nonce"])] = o; self.toR("secure_data_ack", o)
                    elif mt == "secure_data_response":
                        o = inner(m["encrypted"], self.kC)
                        if o is None: continue
                        if o["message"]:
                            self.MOVE[str(o["nonce"])] = o
                            print("  [harvest] CAPTURED", o["message"], "@", o["nonce"], flush=True)
                        else:
                            self.EMPTY[str(o["nonce"])] = o
                        self.toR("secure_data_response", o)
            if "41" in self.MOVE and "43" in self.MOVE: break
            time.sleep(0.01)
        print("[harvest] MOVE41", self.MOVE.get("41", {}).get("message"),
              "MOVE43", self.MOVE.get("43", {}).get("message"), flush=True)
        return "41" in self.MOVE and "43" in self.MOVE

    # ---------- run 3: deliver the 9 path moves at NONCES, then stop on the flag ----------
    def deliver(self):
        self.kR = None; ti = [0]; done = [False]
        self.start()
        t0 = time.time()
        while time.time() - t0 < 90:
            for m in self.rx(): self._deliver(m, ti, done)
            if done[0]: break
            time.sleep(0.01)
        for _ in range(20):
            st = self._state()
            print("[deliver] pos", st.get("pos"), "running", st.get("running"), "flag:", st.get("flag"), flush=True)
            f = st.get("flag", "")
            if f and "not yet" not in f.lower() and "no flag" not in f.lower(): break
            time.sleep(1.0)

    def _state(self):
        try: return rclient.state()
        except Exception: return {}

    def _deliver(self, m, ti, done):
        mt, src = m.get("msg_type"), int(m.get("src", -1))
        if src in (CTRL, FAKEBOT) or mt == "debug": return
        if mt == "validate":
            self.tx({"msg_type": "validate", "src": FAKEBOT, "dst": CTRL_NEW, "challenge": m["challenge"]}); return
        if mt == "ack_validate":
            self.tx({"msg_type": "ack_validate", "src": CTRL, "dst": ROBOT, "response": m["response"]}); return
        if mt == "key_exchange":
            self.kR = monocypher.key_exchange(self.priv_R, bytes.fromhex(m["key"]))
            self.tx({"msg_type": "ack_key_exchange", "src": CTRL, "dst": ROBOT, "key": self.pub(self.priv_R)}); return
        if self.kR is None: return
        if mt == "secure_data":                 # gm -> ack with EMPTY[n]
            o = inner(m["encrypted"], self.kR); n = o["nonce"]; self.toR("secure_data_ack", self.EMPTY[str(n)])
        elif mt == "secure_data_request":        # request -> deliver move at target nonce, else empty
            o = inner(m["encrypted"], self.kR); n = o["nonce"]
            if ti[0] < len(NONCES) and n == NONCES[ti[0]]:
                self.toR("secure_data_response", self.MOVE[str(n)])
                st = self._state()
                print("[deliver]", PATH[ti[0]], "@", n, "-> pos", st.get("pos"), flush=True)
                ti[0] += 1
                if ti[0] == len(NONCES):
                    time.sleep(0.3); rclient.stop(); done[0] = True
            else:
                self.toR("secure_data_response", self.EMPTY[str(n)])

    def run(self, B):
        rclient.BASE = B
        self.setup()
        self.collect()
        need = ["3","9","15","21","27","33","39"]
        if not all(x in self.MOVE for x in need):
            print("COLLECT INCOMPLETE", flush=True); return
        # verify demo directions
        want = {"3":"south","9":"east","15":"north","21":"west","27":"south","33":"east","39":"north"}
        for n, d in want.items():
            if self.MOVE[n]["message"] != d:
                print("UNEXPECTED demo move @", n, self.MOVE[n]["message"], flush=True)
        if not self.harvest():
            print("HARVEST FAILED", flush=True); return
        self.deliver()

if __name__ == "__main__":
    Solver().run(sys.argv[1])
