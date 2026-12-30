import json, time, requests
S = requests.Session()
BASE = None

def _retry(fn, tries=6):
    last = None
    for i in range(tries):
        try:
            return fn()
        except Exception as e:
            last = e
            time.sleep(0.4 * (i + 1))
    raise last

def _get(path, as_json=True):
    def go():
        r = S.get(BASE + path, timeout=15)
        return r.json() if as_json else r.text
    return _retry(go)

def rx():    return _get("/radio_rx")
def tx(m):   return _retry(lambda: S.post(BASE + "/radio_tx", json=m, timeout=15).text)
def start(): return _get("/start", False)
def stop():  return _get("/stop", False)
def state(): return _get("/state")
