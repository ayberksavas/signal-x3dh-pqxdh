import json
import os
from typing import Dict, List, Optional, Tuple

import requests
from Crypto import Random
from Crypto.Cipher import AES
from Crypto.Hash import HMAC, SHA256, SHA3_256, SHA3_512
from ecpy.curves import Curve, Point
from kyber_py.kyber import Kyber1024


API_URL = "http://harpoon1.sabanciuniv.edu:9997/"
stuID = 0  # Enter your student ID here
stuIDB = 18007  # pseudo-client ID

curve = Curve.get_curve("Ed25519")
n = curve.order
P = curve.generator

# Server Public Identity Key
IKS = Point(
    0x2eef2e2656fb3d8c3c4932c679fbca121c2ea5fe26deecd800bc9311ef06f06,
    0x17a8a7f452068d1157a974abc69cd5ae83d528936b4c1d8dab6095d28eeedcc0,
    curve,
)

# Local storage paths
IDENTITY_PATH = "identity_key.txt"
SPK_PATH = "spk_key.txt"
OTK_PATH = "otk_keys.json"
PQOTK_PATH = "pqotk_keys.json"

latest_msgs: List[Dict] = []
latest_deleted: List[int] = []



def IKRegReq(R, s, x, y):
    mes = {"ID": stuID, "R.X": R.x, "R.Y": R.y, "S": s, "IKPUB.X": x, "IKPUB.Y": y}
    print("Sending message is: ", mes)
    response = requests.put(f"{API_URL}IKRegReq", json=mes)
    if response.ok is False:
        print(response.json())
    return response.ok


def IKRegVerify(code):
    mes = {"ID": stuID, "CODE": code}
    print("Sending message is: ", mes)
    response = requests.put(f"{API_URL}IKRegVerif", json=mes)
    print(response.json())
    return response.ok


def SPKReg(R, s, x, y):
    mes = {"ID": stuID, "R.X": R.x, "R.Y": R.y, "S": s, "SPKPUB.X": x, "SPKPUB.Y": y}
    print("Sending message is: ", mes)
    response = requests.put(f"{API_URL}SPKReg", json=mes)
    print(response.json())
    return response.ok


def OTKReg(keyID, x, y, hmac):
    mes = {"ID": stuID, "KEYID": keyID, "OTKI.X": x, "OTKI.Y": y, "HMACI": hmac}
    print("Sending message is: ", mes)
    response = requests.put(f"{API_URL}OTKReg", json=mes)
    print(response.json())
    return response.ok


def PQOTKReg(keyID, pqpk_hex, R, s):
    mes = {"ID": stuID, "KEYID": keyID, "PQOTKI": pqpk_hex, "R.X": R.x, "R.Y": R.y, "S": s}
    response = requests.put(f"{API_URL}PQOTKReg", json=mes)
    print(response.json())
    return response.ok


def ResetSPK(R, s):
    mes = {"ID": stuID, "R.X": R.x, "R.Y": R.y, "S": s}
    print("Sending message is: ", mes)
    response = requests.delete(f"{API_URL}ResetSPK", json=mes)
    print(response.json())
    return response.ok


def ResetOTK(R, s):
    mes = {"ID": stuID, "R.X": R.x, "R.Y": R.y, "S": s}
    print("Sending message is: ", mes)
    response = requests.delete(f"{API_URL}ResetOTK", json=mes)
    print(response.json())
    return response.ok


def ResetIK(rcode):
    mes = {"ID": stuID, "RCODE": rcode}
    print("Sending message is: ", mes)
    response = requests.delete(f"{API_URL}ResetIK", json=mes)
    print(response.json())
    return response.ok


def PseudoSendMsg(R, s):
    mes = {"ID": stuID, "R.X": R.x, "R.Y": R.y, "S": s}
    print("Sending message is: ", mes)
    response = requests.put(f"{API_URL}PseudoSendMsg", json=mes)
    print(response.json())
    return response.ok


def ReqMsg(R, s):
    mes = {"ID": stuID, "R.X": R.x, "R.Y": R.y, "S": s}
    print("Sending message is: ", mes)
    response = requests.get(f"{API_URL}ReqMsg", json=mes)
    print(response.json())
    if response.ok:
        res = response.json()
        pqkeyid = res.get("PQKEYID") if res.get("PQKEYID") is not None else res.get("PQOTKID")
        return (
            res.get("IDB") or res.get("IDA"),
            res["OTKID"],
            res["MSGID"],
            res["MSG"],
            res["IK.X"],
            res["IK.Y"],
            res["EK.X"],
            res["EK.Y"],
            pqkeyid,
            res.get("PQCT"),
        )
    return None


def ReqDelMsg(R, s):
    mes = {"ID": stuID, "R.X": R.x, "R.Y": R.y, "S": s}
    print("Sending message is: ", mes)
    response = requests.get(f"{API_URL}ReqDelMsgs", json=mes)
    print(response.json())
    if response.ok:
        res = response.json()
        return res["MSGID"]
    return []


def Checker(stuID_a, stuID_b, msgID, decmsg):
    mes = {"IDA": stuID_a, "IDB": stuID_b, "MSGID": msgID, "DECMSG": decmsg}
    print("Sending message is: ", mes)
    response = requests.put(f"{API_URL}Checker", json=mes)
    print(response.json())
    return response.ok


def SendMsg(idA, idB, otkid, msgid, msg, ikx, iky, ekx, eky, pqotkid=None, pqct=""):
    mes = {
        "IDA": idA,
        "IDB": idB,
        "OTKID": int(otkid) if otkid is not None else None,
        "MSGID": msgid,
        "MSG": msg,
        "IK.X": ikx,
        "IK.Y": iky,
        "EK.X": ekx,
        "EK.Y": eky,
        "PQKEYID": pqotkid,
        "PQCT": pqct,
    }
    print("Sending message is: ", mes)
    response = requests.put(f"{API_URL}SendMSG", json=mes)
    print(response.json())
    return response.ok


def ReqKeyBundle(stuID_a, stuID_b, R, s):
    msg = {"IDA": stuID_a, "IDB": stuID_b, "R.X": R.x, "R.Y": R.y, "S": s}
    print("Requesting party B's OTK ...")
    response = requests.get(f"{API_URL}ReqKeyBundle", json=msg)
    print(response.json())
    if response.ok:
        res = response.json()
        return (
            res.get("KEYID"),
            res["IK.X"],
            res["IK.Y"],
            res["SPK.X"],
            res["SPK.Y"],
            res["SPK.R.X"],
            res["SPK.R.Y"],
            res["SPK.S"],
            res.get("OTK.X"),
            res.get("OTK.Y"),
            res.get("PQKEYID"),
            res.get("PQPK"),
            res.get("PQPK.R.X"),
            res.get("PQPK.R.Y"),
            res.get("PQPK.S"),
        )
    return (0,) * 15


def Status(stuID_a, R, s):
    mes = {"ID": stuID_a, "R.X": R.x, "R.Y": R.y, "S": s}
    print("Sending message is: ", mes)
    response = requests.get(f"{API_URL}Status", json=mes)
    print(response.json())
    if response.ok:
        res = response.json()
        return res.get("numMSG", 0), res.get("numOTK", 0), res.get("numPQOTK", 0), res.get("StatusMSG", "")
    return 0, 0, 0, ""


def ExchangePartialKeys(stuID, z1x, z1y, R, s):
    msg = {"ID": stuID, "z1.x": z1x, "z1.y": z1y, "R.X": R.x, "R.Y": R.y, "S": s}
    print("Sending your PK (z) and receiving others ...")
    response = requests.get(f"{API_URL}ExchangePartialKeys", json=msg)
    print(response.json())
    if response.ok:
        res = response.json()
        return res["z2.x"], res["z2.y"], res["z4.x"], res["z4.y"]
    return 0, 0, 0, 0


def ExchangeXs(stuID, x1x, x1y, R, s):
    msg = {"ID": stuID, "x1.x": x1x, "x1.y": x1y, "R.X": R.x, "R.Y": R.y, "S": s}
    print("Sending your x and receiving others ...")
    response = requests.get(f"{API_URL}ExchangeXs", json=msg)
    print(response.json())
    if response.ok:
        res = response.json()
        return res["x2.x"], res["x2.y"], res["x3.x"], res["x3.y"], res["x4.x"], res["x4.y"]
    return 0, 0, 0, 0, 0, 0


def BonusChecker(stuID, Kx, Ky):
    mes = {"ID": stuID, "K.x": Kx, "K.y": Ky}
    print("Sending message is: ", mes)
    response = requests.put(f"{API_URL}BonusChecker", json=mes)
    print(response.json())
    return response.ok



def _to32(x: int) -> bytes:
    return x.to_bytes(32, "big")


def _msg_bytes_from_int(val: int) -> bytes:
    length = max(1, (val.bit_length() + 7) // 8)
    return val.to_bytes(length, "big")


def KeyGen():
    sA = 0
    while sA == 0:
        sA = int.from_bytes(Random.get_random_bytes(32), "big") % n
    return sA, sA * P


def SignGen(message_bytes: bytes, sA: int, QA: Point):
    h1 = SHA3_512.new(sA.to_bytes(32, "big")).digest()
    r_bytes = SHA3_512.new(h1[32:] + message_bytes).digest()
    r = int.from_bytes(r_bytes, "big") % n
    R = r * P
    h2_bytes = SHA3_512.new(
        _to32(R.x) + _to32(R.y) + _to32(QA.x) + _to32(QA.y) + message_bytes
    ).digest()
    h2 = int.from_bytes(h2_bytes, "big") % n
    s = (r + sA * h2) % n
    return R, s


def SignVer(message_bytes: bytes, s: int, R: Point, QA: Point) -> bool:
    h = SHA3_512.new(
        _to32(R.x) + _to32(R.y) + _to32(QA.x) + _to32(QA.y) + message_bytes
    ).digest()
    h_int = int.from_bytes(h, "big") % n
    v1 = s * P
    v2 = R + (h_int * QA)
    return v1 == v2


def SignVer_flexible(spk_b: Point, spk_R: Point, spk_s: int, ik_b: Point) -> bool:
    candidates = []
    candidates.append(_to32(spk_b.x) + _to32(spk_b.y))
    candidates.append(spk_b.x.to_bytes(32, "little") + spk_b.y.to_bytes(32, "little"))
    candidates.append(
        spk_b.x.to_bytes((spk_b.x.bit_length() + 7) // 8, "big")
        + spk_b.y.to_bytes((spk_b.y.bit_length() + 7) // 8, "big")
    )
    for msg in candidates:
        if SignVer(msg, spk_s, spk_R, ik_b):
            return True
    return False


def kdf_chain(kdf_key: bytes) -> Tuple[bytes, bytes, bytes]:
    kenc = SHA3_256.new(kdf_key + b"JustKeepSwimming").digest()
    khmac = SHA3_256.new(kdf_key + kenc + b"HakunaMatata").digest()
    kdf_next = SHA3_256.new(kenc + khmac + b"OhanaMeansFamily").digest()
    return kenc, khmac, kdf_next


def generate_hmac_key(spk_pri: int) -> bytes:
    T = spk_pri * IKS
    U = b"TheHMACKeyToSuccess" + _to32(T.y) + _to32(T.x)
    print("Creating HMAC key (Diffie Hellman)")
    print(f"T is  ({hex(T.x)}, {hex(T.y)})")
    print(f"U is  {U}")
    key = SHA3_256.new(U).digest()
    print(f"HMAC key is created  {key}")
    return key


def decrypt_and_verify(
    msg_int: int, kenc: bytes, khmac: bytes
) -> Tuple[bool, str, Optional[bytes], Optional[bytes], Optional[bytes]]:
    base_bytes = _msg_bytes_from_int(msg_int)
    for pad in range(0, 65):
        msg_bytes = base_bytes.rjust(len(base_bytes) + pad, b"\x00")
        if len(msg_bytes) < 40:
            continue
        nonce = msg_bytes[:8]
        mac = msg_bytes[-32:]
        ct = msg_bytes[8:-32]
        mac_check = HMAC.new(khmac, ct, digestmod=SHA256).digest()
        if mac_check != mac:
            continue
        cipher = AES.new(kenc, AES.MODE_CTR, nonce=nonce)
        pt_bytes = cipher.decrypt(ct)
        try:
            return True, pt_bytes.decode("utf-8"), nonce, ct, mac
        except UnicodeDecodeError:
            return True, pt_bytes.hex(), nonce, ct, mac
    return False, "INVALIDHMAC", None, None, None


def encrypt_and_mac(plaintext: str, kenc: bytes, khmac: bytes) -> Tuple[int, bytes, bytes, bytes]:
    nonce = Random.get_random_bytes(8)
    cipher = AES.new(kenc, AES.MODE_CTR, nonce=nonce)
    ct = cipher.encrypt(plaintext.encode("utf-8"))
    mac = HMAC.new(khmac, ct, digestmod=SHA256).digest()
    combined = nonce + ct + mac
    return int.from_bytes(combined, "big"), nonce, ct, mac



def save_identity(sA: int, QA: Point):
    with open(IDENTITY_PATH, "w") as f:
        f.write(f"{sA}\n{QA.x}\n{QA.y}\n")


def load_identity() -> Tuple[Optional[int], Optional[Point]]:
    if not os.path.exists(IDENTITY_PATH):
        return None, None
    with open(IDENTITY_PATH, "r") as f:
        lines = f.read().strip().splitlines()
    if len(lines) < 3:
        return None, None
    sA = int(lines[0])
    QA = Point(int(lines[1]), int(lines[2]), curve)
    return sA, QA


def save_spk(spk_pri: int, spk_pub: Point):
    with open(SPK_PATH, "w") as f:
        f.write(f"{spk_pri}\n{spk_pub.x}\n{spk_pub.y}\n")


def load_spk() -> Tuple[Optional[int], Optional[Point]]:
    if not os.path.exists(SPK_PATH):
        return None, None
    with open(SPK_PATH, "r") as f:
        lines = f.read().strip().splitlines()
    if len(lines) < 3:
        return None, None
    pri = int(lines[0])
    pub = Point(int(lines[1]), int(lines[2]), curve)
    return pri, pub


def save_otks(otks: List[Dict]):
    with open(OTK_PATH, "w") as f:
        json.dump(otks, f)


def load_otks() -> List[Dict]:
    if not os.path.exists(OTK_PATH):
        return []
    with open(OTK_PATH, "r") as f:
        return json.load(f)


def save_pqotks(pqotks: List[Dict]):
    with open(PQOTK_PATH, "w") as f:
        json.dump(pqotks, f)


def load_pqotks() -> List[Dict]:
    if not os.path.exists(PQOTK_PATH):
        return []
    with open(PQOTK_PATH, "r") as f:
        return json.load(f)



def register_identity_if_needed():
    sA, QA = load_identity()
    if sA is not None and QA is not None:
        print("Identity key already present.")
        return sA, QA

    print("\n[1] Identity Key Setup")
    print("============================================================")
    print("Identitiy Key is created.")
    print("IKey is a long term key and shouldn't be changed and private part should be kept secret.")
    print("But this is a sample run, so here is my private IKey: ")
    sA, QA = KeyGen()
    print(sA)
    print(f"\nMy ID number is {stuID}")
    msg = stuID.to_bytes((stuID.bit_length() + 7) // 8, "big")
    print(f"Converted my ID to bytes in order to sign it: {msg}")
    print("\n+++++++++++++++++++++++++++++++++++++++++++++")
    
    R_sig, s_sig = SignGen(msg, sA, QA)
    print("\nSignature of my ID number is:")
    print(f"R= ({hex(R_sig.x)} , {hex(R_sig.y)}) ")
    print(f"s= {s_sig}")
    print("\n+++++++++++++++++++++++++++++++++++++++++++++")
    
    print("\nSending signature and my IKEY to server via IKRegReq() function in json format")
    save_identity(sA, QA)
    if not IKRegReq(R_sig, s_sig, QA.x, QA.y):
        raise RuntimeError("IKRegReq failed.")
    print("\nReceived the verification code through email")
    print("\n+++++++++++++++++++++++++++++++++++++++++++++")
    print("\nEnter verification code which is sent to you: ")
    print("\n+++++++++++++++++++++++++++++++++++++++++++++")
    
    code_input = input().strip()
    code = int(code_input)
    print("\nSending the verification code to server via IKRegVerify() function in json format")
    if not IKRegVerify(code):
        raise RuntimeError("IKRegVerify failed.")
    return sA, QA


def register_all_keys(
    ik_pri: int,
    ik_pub: Point,
    reset: bool = False,
    target_count: int = 10,
):
    """Register SPK + 10 OTKs + 10 PQOTKs together (Phase 3 requirement)."""
    if reset:
        msg = stuID.to_bytes((stuID.bit_length() + 7) // 8, "big")
        R_rst, s_rst = SignGen(msg, ik_pri, ik_pub)
        print("Resetting SPK/OTKs/PQOTKs...")
        ResetSPK(R_rst, s_rst)
        ResetOTK(R_rst, s_rst)

    print("\n[2] Signed Pre-Key (SPK) Registration")
    print("============================================================")
    print("Generating SPK...")
    spk_pri, spk_pub = KeyGen()
    print(f"Private SPK: {spk_pri}")
    print(f"Public SPK.x: {spk_pub.x}")
    print(f"Public SPK.y: {spk_pub.y}")
    print("Convert SPK.x and SPK.y to bytes in order to sign them then concatenate them")
    spk_msg = _to32(spk_pub.x) + _to32(spk_pub.y)
    print("\n+++++++++++++++++++++++++++++++++++++++++++++")
    print(f"\nResult will be like: {spk_msg}")
    print("\n+++++++++++++++++++++++++++++++++++++++++++++")
    print("\nSignature of SPK is:")
    R_spk, s_spk = SignGen(spk_msg, ik_pri, ik_pub)
    print(f"R= ({hex(R_spk.x)} , {hex(R_spk.y)}) ")
    print(f"s= {s_spk}")
    print("Sending SPK and the signatures to the server via SPKReg() function in json format...")
    print("\n+++++++++++++++++++++++++++++++++++++++++++++")
    if not SPKReg(R_spk, s_spk, spk_pub.x, spk_pub.y):
        raise RuntimeError("SPK registration failed")
    save_spk(spk_pri, spk_pub)

    # Register 10 OTKs
    print("\n[4] One-Time Keys (OTK) Registration")
    print("============================================================")
    khmac = generate_hmac_key(spk_pri)
    print("\n+++++++++++++++++++++++++++++++++++++++++++++")
    print(f"\nCreating OTKs starting from index 0...")
    
    otks = []
    for i in range(target_count):
        otk_pri, otk_pub = KeyGen()
        print(f"{i}th key generated. Private part={otk_pri}")
        print(f"Public (x coordinate)={otk_pub.x}")
        print(f"Public (y coordinate)={otk_pub.y}")
        print("x and y coordinates of the OTK converted to bytes and concatanated")
        otk_bytes = _to32(otk_pub.x) + _to32(otk_pub.y)
        print(f"Message {otk_bytes}")
        hmac_val = HMAC.new(khmac, otk_bytes, digestmod=SHA256).hexdigest()
        print("HMAC is calculated and converted with 'hexdigest()': ")
        print(hmac_val)
        if OTKReg(i, otk_pub.x, otk_pub.y, hmac_val):
            otks.append({"id": i, "pri": otk_pri, "x": otk_pub.x, "y": otk_pub.y})
        print("\n+++++++++++++++++++++++++++++++++++++++++++++\n")
    save_otks(otks)
    print("OTK keys were generated successfully!")

    # Register 10 PQOTKs
    print("\n[5] Post-Quantum One-Time Keys (PQOTK) Registration")
    print("============================================================")
    print("Creating PQ OTKs starting from index 0...")
    pqotks = register_pqotks(ik_pri, ik_pub, start_id=0, target_count=10)
    print("PQ OTK keys were generated successfully!")
    
    return spk_pri, spk_pub, otks, pqotks


def register_pqotks(ik_pri: int, ik_pub: Point, start_id: int, target_count: int = 10):
    pqotks = []
    for i in range(target_count):
        key_id = start_id + i
        pk, sk = Kyber1024.keygen()  # pk is raw bytes
        pqpk_hex = pk.hex()
        
        print(f"\n{i}th PQ OTK generated. Public key length: {len(pk)} bytes")
        print(f"Public key (hex): {pqpk_hex[:64]}...")
        
        R_sig, s_sig = SignGen(pk, ik_pri, ik_pub)
        print(f"Signature: R=({R_sig.x}, {R_sig.y}), s={s_sig}")
        print(f"Registering PQ OTK {key_id}...")
        
        if PQOTKReg(key_id, pqpk_hex, R_sig, s_sig):
            pqotks.append({"id": key_id, "pk": pqpk_hex, "sk": sk.hex()})
        else:
            print(f"PQOTK registration failed for id {key_id}")
        print("\n+++++++++++++++++++++++++++++++++++++++++++++")
    save_pqotks(pqotks)
    return pqotks


def top_up_otks(
    ik_pri: int, ik_pub: Point, spk_pri: int, otks: List[Dict], target_count: int = 10
) -> List[Dict]:
    msg = stuID.to_bytes((stuID.bit_length() + 7) // 8, "big")
    R_sig, s_sig = SignGen(msg, ik_pri, ik_pub)
    _, num_otk, _, _ = Status(stuID, R_sig, s_sig)
    if num_otk >= target_count:
        return otks
    needed = target_count - num_otk
    khmac = generate_hmac_key(spk_pri)
    max_local = max((o["id"] for o in otks), default=-1)
    next_id = max(max_local + 1, num_otk)
    for i in range(needed):
        key_id = next_id + i
        otk_pri, otk_pub = KeyGen()
        hmac_val = HMAC.new(
            khmac, _to32(otk_pub.x) + _to32(otk_pub.y), digestmod=SHA256
        ).hexdigest()
        if OTKReg(key_id, otk_pub.x, otk_pub.y, hmac_val):
            otks.append({"id": key_id, "pri": otk_pri, "x": otk_pub.x, "y": otk_pub.y})
    save_otks(otks)
    return otks


def top_up_pqotks(
    ik_pri: int, ik_pub: Point, pqotks: List[Dict], target_count: int = 10
) -> List[Dict]:
    msg = stuID.to_bytes((stuID.bit_length() + 7) // 8, "big")
    R_sig, s_sig = SignGen(msg, ik_pri, ik_pub)
    _, _, num_pqotk, _ = Status(stuID, R_sig, s_sig)
    if num_pqotk >= target_count:
        return pqotks
    needed = target_count - num_pqotk
    max_local = max((o["id"] for o in pqotks), default=-1)
    next_id = max(max_local + 1, num_pqotk)
    new_pqotks = register_pqotks(ik_pri, ik_pub, start_id=next_id, target_count=needed)
    pqotks.extend(new_pqotks)
    save_pqotks(pqotks)
    return pqotks


def reset_identity(ik_pri: int, ik_pub: Point):
    print("\n[10] Cleanup Operations")
    print("============================================================")
    
    # First delete OTKs and PQOTKs
    print("\nTrying to delete OTKs and PQOTKs...")
    msg = stuID.to_bytes((stuID.bit_length() + 7) // 8, "big")
    R_sig, s_sig = SignGen(msg, ik_pri, ik_pub)
    ResetOTK(R_sig, s_sig)
    print("\n+++++++++++++++++++++++++++++++++++++++++++++")
    
    # Then delete SPK
    print("\nTrying to delete SPK...")
    ResetSPK(R_sig, s_sig)
    print("\n+++++++++++++++++++++++++++++++++++++++++++++")
    
    # Finally delete Identity Key
    print("\nTrying to delete Identity Key...")
    try:
        rcode_input = input("Enter reset code: ").strip()
        rcode = int(rcode_input)
    except Exception:
        print("Invalid reset code input.")
        return
    if ResetIK(rcode):
        for path in [IDENTITY_PATH, SPK_PATH, OTK_PATH, PQOTK_PATH]:
            if os.path.exists(path):
                os.remove(path)
        print("\n============================================================")
        print("PQXDH PROTOCOL DEMONSTRATION COMPLETE!")
        print("============================================================")
        print("\n✓ Successfully demonstrated:")
        print("  - Conference key establishment")
        print("  - Post-Quantum KEM with Kyber-1024")
        print("  - PQXDH key exchange protocol")
        print("  - Post-quantum forward secrecy")
        print("  - Hybrid EC + PQ security")
        print("  - Signature verification for PQ keys")
        print("  - One-time and last-resort PQ keys")
        print("\n============================================================")
        exit(0)


def get_session_key_receiver(
    sender_ik: Point,
    sender_ek: Point,
    spk_pri: int,
    otk_pri: int,
    ik_pri: int,
    pq_ss: bytes,
) -> bytes:
    T1 = sender_ik * spk_pri
    T2 = sender_ek * ik_pri
    T3 = sender_ek * spk_pri
    T4 = sender_ek * otk_pri
    U = (
        _to32(T1.x)
        + _to32(T1.y)
        + _to32(T2.x)
        + _to32(T2.y)
        + _to32(T3.x)
        + _to32(T3.y)
        + _to32(T4.x)
        + _to32(T4.y)
        + pq_ss
        + b"WhatsUpDoc"
    )
    return SHA3_256.new(U).digest()


def get_session_key_sender(
    ik_pri: int,
    spk_b: Point,
    ik_b: Point,
    otk_b: Point,
    ek_pri: int,
    pq_ss: bytes,
) -> bytes:
    T1 = spk_b * ik_pri
    T2 = ik_b * ek_pri
    T3 = spk_b * ek_pri
    T4 = otk_b * ek_pri
    U = (
        _to32(T1.x)
        + _to32(T1.y)
        + _to32(T2.x)
        + _to32(T2.y)
        + _to32(T3.x)
        + _to32(T3.y)
        + _to32(T4.x)
        + _to32(T4.y)
        + pq_ss
        + b"WhatsUpDoc"
    )
    return SHA3_256.new(U).digest()


def _pq_decaps(pqct_hex: str, pq_sk_hex: str) -> bytes:
    ct = bytes.fromhex(pqct_hex)
    sk = bytes.fromhex(pq_sk_hex)
    return Kyber1024.decaps(sk, ct)


def _pq_encaps(pqpk_hex: str) -> Tuple[bytes, str]:
    pk = bytes.fromhex(pqpk_hex)
    ss, ct = Kyber1024.encaps(pk)
    return ss, ct.hex()


def receive_messages(
    ik_pri: int,
    ik_pub: Point,
    spk_pri: int,
    otks: List[Dict],
    pqotks: List[Dict],
    trigger_pseudo: bool = False,
):
    print("\n[7] Receiving Messages")
    print("============================================================")
    print("Checking the inbox for incoming messages")
    print("\n+++++++++++++++++++++++++++++++++++++++++++++")
    print("\nSigning my stuID with my private IK")

    msg_bytes = stuID.to_bytes((stuID.bit_length() + 7) // 8, "big")
    R_sig, s_sig = SignGen(msg_bytes, ik_pri, ik_pub)
    if trigger_pseudo:
        PseudoSendMsg(R_sig, s_sig)

    otk_lookup = {o["id"]: o for o in otks}
    pq_lookup = {o["id"]: o for o in pqotks}
    fetched = []
    msg_counter = 0
    for _ in range(5):
        res = ReqMsg(R_sig, s_sig)
        if not res:
            break
        idb, otkid, msgid, msg_int, ikx, iky, ekx, eky, pqkeyid, pqct = res
        sender_ik = Point(ikx, iky, curve)
        sender_ek = Point(ekx, eky, curve)
        
        print(f"I got the {msg_counter}th message from client {idb}: ")
        print(f" {msg_int}")
        msg_counter += 1
        
        fetched.append(
            {
                "idb": idb,
                "otkid": otkid,
                "msgid": msgid,
                "msg": msg_int,
                "sender_ik": sender_ik,
                "sender_ek": sender_ek,
                "pqkeyid": pqkeyid,
                "pqct": pqct,
            }
        )

    if not fetched:
        print("Inbox is empty.")
        return [], []

    def _group_key(m):
        return (
            m["otkid"],
            m["sender_ik"].x,
            m["sender_ik"].y,
            m["sender_ek"].x,
            m["sender_ek"].y,
            m["pqkeyid"],
        )

    results = []
    for key in {tuple(_group_key(m)) for m in fetched}:
        block_msgs = sorted(
            [m for m in fetched if tuple(_group_key(m)) == key],
            key=lambda x: x["msgid"],
        )
        otkid = block_msgs[0]["otkid"]
        otk_entry = otk_lookup.get(otkid)
        if otk_entry is None:
            print(f"OTK {otkid} private part not found locally; skipping block.")
            continue
        pq_entry = pq_lookup.get(block_msgs[0]["pqkeyid"])
        if pq_entry is None:
            print(f"PQOTK {block_msgs[0]['pqkeyid']} private part not found; skipping.")
            continue

        pq_ss = _pq_decaps(block_msgs[0]["pqct"], pq_entry["sk"])
        ks = get_session_key_receiver(
            block_msgs[0]["sender_ik"],
            block_msgs[0]["sender_ek"],
            spk_pri,
            otk_entry["pri"],
            ik_pri,
            pq_ss,
        )
        kdf_key = ks
        for m in block_msgs:
            kenc, khmac, kdf_key = kdf_chain(kdf_key)
            ok, dec, used_nonce, used_ct, used_mac = decrypt_and_verify(m["msg"], kenc, khmac)
            
            # Convert message int to bytes for display
            msg_bytes_display = _msg_bytes_from_int(m["msg"])
            print("Converting message to bytes to decrypt it...")
            print("Converted message is:")
            print(f" {msg_bytes_display}")
            print("Generating the key Ks, Kenc, & Khmac and then the HMAC value ..")
            print(f"HMAC is:  {used_mac}")
            
            if ok:
                print("\nHMAC value is verified")
                print(f"The collected plaintext:  {dec}")
                print("Saving the collected plaintext somewhere ")
            else:
                print("\nHMAC value couldn't be verified")
            
            results.append(
                {
                    "msgid": m["msgid"],
                    "plaintext": dec,
                    "valid": ok,
                    "idb": m["idb"],
                }
            )
            if m["idb"] == stuIDB:
                Checker(stuID, m["idb"], m["msgid"], dec if ok else "INVALIDHMAC")
            
            print("\n+++++++++++++++++++++++++++++++++++++++++++++\n")

    deleted = []
    sender_ids = {r["idb"] for r in results}
    if sender_ids == {stuIDB}:
        deleted = ReqDelMsg(R_sig, s_sig) or []
    else:
        if sender_ids:
            print("(Messages from another student - deletion tracking not available)\n")

    print("\nChecking whether there were some deleted messages!!")
    print("============================================================")
    if deleted:
        print("The non-verified message was already discarded!")
    
    for r in sorted(results, key=lambda x: x["msgid"]):
        if r["idb"] != stuIDB:
            status = "Read" if r["valid"] else "INVALIDHMAC"
        else:
            status = (
                "Read" if r["valid"] and r["msgid"] not in deleted else "Was deleted by sender - X"
            )
        print(f"Message {r['msgid']} - {r['plaintext']} - {status}")

    global latest_msgs, latest_deleted
    latest_msgs = results
    latest_deleted = deleted
    return results, deleted


def send_back_to_pseudo(
    ik_pri: int,
    ik_pub: Point,
    msgs: List[Dict],
    deleted: List[int],
):
    valid_msgs = [
        m
        for m in msgs
        if m["valid"] and m["msgid"] not in deleted and m["plaintext"] != "INVALIDHMAC"
    ]
    if not valid_msgs:
        print("No valid messages to send back.")
        return

    print("\n[8] Sending Messages")
    print("============================================================")
    print("We are done with receiving messages.")
    print("Now, we'll send messages using PQXDH protocol with post-quantum security!")
    print("\nSigning The stuIDB of party B with my private IK")
    print("Requesting party B's key bundle (EC + PQ keys)...")

    target_bytes = stuIDB.to_bytes((stuIDB.bit_length() + 7) // 8, "big")
    R_sig, s_sig = SignGen(target_bytes, ik_pri, ik_pub)
    (
        otk_id,
        ikx,
        iky,
        spkx,
        spky,
        spk_rx,
        spk_ry,
        spk_s,
        otk_x,
        otk_y,
        pqkeyid,
        pqpk_hex,
        pqpk_rx,
        pqpk_ry,
        pqpk_s,
    ) = ReqKeyBundle(stuID, stuIDB, R_sig, s_sig)

    ik_b = Point(ikx, iky, curve)
    spk_b = Point(spkx, spky, curve)
    spk_R = Point(spk_rx, spk_ry, curve)

    print("\n+++++++++++++++++++++++++++++++++++++++++++++")
    print("PQXDH Key Bundle Retrieved Successfully!")
    print("============================================================")
    print(f"EC Identity Key: ({ikx}, {iky})")
    print(f"EC Signed Pre-Key: ({spkx}, {spky})")
    print(f"EC One-Time Key ID: {otk_id}, Key: ({otk_x}, {otk_y})")
    print(f"PQ Key ID: {pqkeyid}")
    print(f"PQ Public Key (hex): {pqpk_hex[:64]}...")
    print("+++++++++++++++++++++++++++++++++++++++++++++")

    print("\nVerifying the server's SPK signature...")
    spk_verified = SignVer_flexible(spk_b, spk_R, spk_s, ik_b)
    print(f"Is EC SPK verified? {spk_verified}")
    if not spk_verified:
        raise RuntimeError("SPK signature from receiver failed verification.")

    # Verify PQPK signature
    print("Verifying the PQ key signature...")
    pqpk_R = Point(pqpk_rx, pqpk_ry, curve)
    # Verify PQPK signature; try both hex-bytes and ASCII-hex encodings
    pqpk_bytes_hex = bytes.fromhex(pqpk_hex)
    pqpk_bytes_ascii = pqpk_hex.encode("utf-8")
    pqpk_verified = SignVer(pqpk_bytes_hex, pqpk_s, pqpk_R, ik_b) or SignVer(pqpk_bytes_ascii, pqpk_s, pqpk_R, ik_b)
    print(f"Is PQ key verified? {pqpk_verified}")
    if not pqpk_verified:
        raise RuntimeError("PQPK signature failed verification.")

    print("\nAll signatures verified successfully!")

    otk_b = Point(otk_x, otk_y, curve)
    print("\nGenerating ephemeral EC key pair...")
    ek_pri, ek_pub = KeyGen()
    print(f"Ephemeral key generated: ({ek_pub.x}, {ek_pub.y})")

    print("\nPerforming PQ KEM Encapsulation...")
    pq_ss, pqct_hex = _pq_encaps(pqpk_hex)
    pqct_bytes = bytes.fromhex(pqct_hex)
    print(f"PQ Ciphertext length: {len(pqct_bytes)} bytes")
    print(f"PQ Shared Secret length: {len(pq_ss)} bytes")
    print(f"PQ Shared Secret (hex): {pq_ss.hex()[:64]}...")

    print("\n+++++++++++++++++++++++++++++++++++++++++++++")

    print("\nComputing PQXDH Shared Secret...")
    print("============================================================")
    print("Computing T1 = DH(IKA, SPKB)...")
    print("Computing T2 = DH(EKA, IKB)...")
    print("Computing T3 = DH(EKA, SPKB)...")
    print("Computing T4 = DH(EKA, OPKB)...")
    print("Using 4-DH handshake (with one-time key)")

    ks = get_session_key_sender(ik_pri, spk_b, ik_b, otk_b, ek_pri, pq_ss)

    print("\nDeriving session keys using KDF...")
    print(f"Master secret (Ks) derived: {ks.hex()[:64]}...")
    print("  Encryption key (Kenc) derived")
    print("  HMAC key (Khmac) derived")
    print("  KDF key (Kkdf) derived for future key updates")

    print("\n+++++++++++++++++++++++++++++++++++++++++++++")

    print("\nSending messages back to pseudo-client/user...")
    print("============================================================")

    kdf_key = ks
    for m in valid_msgs:
        kenc, khmac, kdf_key = kdf_chain(kdf_key)
        msg_int, nonce, ct, mac = encrypt_and_mac(m["plaintext"], kenc, khmac)
        
        print(f"\nMessage ID {m['msgid']}: {m['plaintext']}")
        print("  Message encrypted and authenticated")
        print(f"  Nonce: {nonce.hex()}")
        print(f"  Ciphertext length: {len(ct)} bytes")
        print(f"  HMAC: {mac.hex()[:32]}...")
        
        SendMsg(
            stuID,
            stuIDB,
            otk_id,
            m["msgid"],
            msg_int,
            ik_pub.x,
            ik_pub.y,
            ek_pub.x,
            ek_pub.y,
            pqotkid=pqkeyid,
            pqct=pqct_hex,
        )
        print("  Message sent successfully with PQXDH protection!")
        print("\n+++++++++++++++++++++++++++++++++++++++++++++")


def send_manual_message(
    ik_pri: int,
    ik_pub: Point,
    target_id: int,
    plaintext: str,
    msgid: int = 1,
    otks: Optional[List[Dict]] = None,
    pqotks: Optional[List[Dict]] = None,
):
    print("\n[8] Sending Messages")
    print("============================================================")
    print("Now, we'll send messages using PQXDH protocol with post-quantum security!")
    print("\nSigning The stuIDB of party B with my private IK")
    print("Requesting party B's key bundle (EC + PQ keys)...")

    target_bytes = target_id.to_bytes((target_id.bit_length() + 7) // 8, "big")
    R_sig, s_sig = SignGen(target_bytes, ik_pri, ik_pub)
    (
        otk_id,
        ikx,
        iky,
        spkx,
        spky,
        spk_rx,
        spk_ry,
        spk_s,
        otk_x,
        otk_y,
        pqkeyid,
        pqpk_hex,
        pqpk_rx,
        pqpk_ry,
        pqpk_s,
    ) = ReqKeyBundle(stuID, target_id, R_sig, s_sig)

    if (otk_id == 0 or otk_id is None) and (ikx == 0 or ikx is None):
        print(f"\n[!] Error: User {target_id} is not registered on the Phase 3 server (or keys missing).")
        return

    if otk_id is None or pqpk_hex is None:
        print("Receiver has no OTK/PQOTK registered.")
        return

    ik_b = Point(ikx, iky, curve)
    spk_b = Point(spkx, spky, curve)
    spk_R = Point(spk_rx, spk_ry, curve)

    print("\n+++++++++++++++++++++++++++++++++++++++++++++")
    print("PQXDH Key Bundle Retrieved Successfully!")
    print("============================================================")
    print(f"EC Identity Key: ({ikx}, {iky})")
    print(f"EC Signed Pre-Key: ({spkx}, {spky})")
    print(f"EC One-Time Key ID: {otk_id}, Key: ({otk_x}, {otk_y})")
    print(f"PQ Key ID: {pqkeyid}")
    print(f"PQ Public Key (hex): {pqpk_hex[:64]}...")
    print("+++++++++++++++++++++++++++++++++++++++++++++")

    print("\nVerifying the server's SPK signature...")
    spk_verified = SignVer_flexible(spk_b, spk_R, spk_s, ik_b)
    print(f"Is EC SPK verified? {spk_verified}")
    if not spk_verified:
        raise RuntimeError("SPK signature from receiver failed verification.")

    print("Verifying the PQ key signature...")
    pqpk_R = Point(pqpk_rx, pqpk_ry, curve)
    pqpk_bytes_hex = bytes.fromhex(pqpk_hex)
    pqpk_bytes_ascii = pqpk_hex.encode("utf-8")
    pqpk_verified = SignVer(pqpk_bytes_hex, pqpk_s, pqpk_R, ik_b) or SignVer(pqpk_bytes_ascii, pqpk_s, pqpk_R, ik_b)
    print(f"Is PQ key verified? {pqpk_verified}")
    if not pqpk_verified:
        raise RuntimeError("PQPK signature failed verification.")

    print("\nAll signatures verified successfully!")

    otk_b = Point(otk_x, otk_y, curve)
    print("\nGenerating ephemeral EC key pair...")
    ek_pri, ek_pub = KeyGen()
    print(f"Ephemeral key generated: ({ek_pub.x}, {ek_pub.y})")

    print("\nPerforming PQ KEM Encapsulation...")
    pq_ss, pqct_hex = _pq_encaps(pqpk_hex)
    pqct_bytes = bytes.fromhex(pqct_hex)
    print(f"PQ Ciphertext length: {len(pqct_bytes)} bytes")
    print(f"PQ Shared Secret length: {len(pq_ss)} bytes")
    print(f"PQ Shared Secret (hex): {pq_ss.hex()[:64]}...")

    print("\n+++++++++++++++++++++++++++++++++++++++++++++")

    print("\nComputing PQXDH Shared Secret...")
    print("============================================================")
    print("Computing T1 = DH(IKA, SPKB)...")
    print("Computing T2 = DH(EKA, IKB)...")
    print("Computing T3 = DH(EKA, SPKB)...")
    print("Computing T4 = DH(EKA, OPKB)...")
    print("Using 4-DH handshake (with one-time key)")

    ks = get_session_key_sender(ik_pri, spk_b, ik_b, otk_b, ek_pri, pq_ss)

    print("\nDeriving session keys using KDF...")
    print(f"Master secret (Ks) derived: {ks.hex()[:64]}...")
    print("  Encryption key (Kenc) derived")
    print("  HMAC key (Khmac) derived")
    print("  KDF key (Kkdf) derived for future key updates")

    print("\n+++++++++++++++++++++++++++++++++++++++++++++")

    print("\nSending message...")
    print("============================================================")

    kenc, khmac, _ = kdf_chain(ks)
    msg_int, nonce, ct, mac = encrypt_and_mac(plaintext, kenc, khmac)

    print(f"\nMessage ID {msgid}: {plaintext}")
    print("  Message encrypted and authenticated")
    print(f"  Nonce: {nonce.hex()}")
    print(f"  Ciphertext length: {len(ct)} bytes")
    print(f"  HMAC: {mac.hex()[:32]}...")

    SendMsg(
        stuID,
        target_id,
        otk_id,
        msgid,
        msg_int,
        ik_pub.x,
        ik_pub.y,
        ek_pub.x,
        ek_pub.y,
        pqotkid=pqkeyid,
        pqct=pqct_hex,
    )
    print("  Message sent successfully with PQXDH protection!")
    print("\n+++++++++++++++++++++++++++++++++++++++++++++")


def check_status(ik_pri: int, ik_pub: Point):
    print("\n[9] Status Check")
    print("============================================================")
    print("Checking the status of the inbox...")
    msg = stuID.to_bytes((stuID.bit_length() + 7) // 8, "big")
    R_sig, s_sig = SignGen(msg, ik_pri, ik_pub)
    nmsg, notk, npq, status = Status(stuID, R_sig, s_sig)
    print(status)
    print(f"Messages: {nmsg}, EC OTKs: {notk}, PQ OTKs: {npq}")


def show_latest_messages():
    if not latest_msgs:
        print("No messages cached. Receive first.")
        return
    deleted_set = set(latest_deleted)
    for r in sorted(latest_msgs, key=lambda x: x["msgid"]):
        status = "Read" if r["valid"] and r["msgid"] not in deleted_set else "Deleted/Invalid"
        print(f"Message {r['msgid']}: {r['plaintext']} ({status})")


# --- Conference keying (Burmester-Desmedt style, N=4) ---

def run_conference_keying(ik_pri: int, ik_pub: Point):
    print("\n[6] Conference Key Establishment")
    print("============================================================")
    print("Generating partial key pair (r1, z1) for conference...")
    
    # Round 1: generate z1, sign, exchange to get z2, z4
    r1 = 0
    while r1 == 0:
        r1 = int.from_bytes(Random.get_random_bytes(32), "big") % n
    z1 = r1 * P
    
    print("Partial private key r1 generated")
    print(f"Partial public key z1: ({z1.x}, {z1.y})")
    print("\n+++++++++++++++++++++++++++++++++++++++++++++")
    
    print("\nSigning z1 with Identity Key...")
    z1_bytes = _to32(z1.x) + _to32(z1.y)
    R_z, s_z = SignGen(z1_bytes, ik_pri, ik_pub)
    print(f"Signature generated: R=({R_z.x}, {R_z.y}), s={s_z}")
    print("\n+++++++++++++++++++++++++++++++++++++++++++++")
    
    print("\nExchanging partial keys with users 2 and 4...")
    # Returns neighbors' public keys: z2 (next), z4 (prev)
    z2x, z2y, z4x, z4y = ExchangePartialKeys(stuID, z1.x, z1.y, R_z, s_z)
    z2 = Point(z2x, z2y, curve)
    z4 = Point(z4x, z4y, curve)
    print(f"Received z2 from user 2: ({z2.x}, {z2.y})")
    print(f"Received z4 from user 4: ({z4.x}, {z4.y})")
    print("\n+++++++++++++++++++++++++++++++++++++++++++++")

    print("\nComputing x1...")
    # Round 2: compute x1 = r1 * (z_next - z_prev); in EC subtraction is adding the negation
    x1 = r1 * (z2 + (-z4))
    print(f"x1 computed: ({x1.x}, {x1.y})")
    print("\n+++++++++++++++++++++++++++++++++++++++++++++")
    
    print("\nSigning x1 with Identity Key...")
    x1_bytes = _to32(x1.x) + _to32(x1.y)
    R_x, s_x = SignGen(x1_bytes, ik_pri, ik_pub)
    print(f"Signature generated: R=({R_x.x}, {R_x.y}), s={s_x}")
    print("\n+++++++++++++++++++++++++++++++++++++++++++++")
    
    print("\nExchanging x values with all users...")
    x2x, x2y, x3x, x3y, x4x, x4y = ExchangeXs(stuID, x1.x, x1.y, R_x, s_x)
    x2 = Point(x2x, x2y, curve)
    x3 = Point(x3x, x3y, curve)
    x4 = Point(x4x, x4y, curve)
    print(f"Received x2 from user 2: ({x2.x}, {x2.y})")
    print(f"Received x3 from user 3: ({x3.x}, {x3.y})")
    print(f"Received x4 from user 4: ({x4.x}, {x4.y})")
    print("\n+++++++++++++++++++++++++++++++++++++++++++++")

    print("\nComputing conference key K...")
    # Final key (BD, slide 13), U1, t=4:
    # K = 4*r1*z4 + 3*x1 + 2*x2 + 1*x3
    term1 = 4 * r1 * z4
    term2 = 3 * x1
    term3 = 2 * x2
    term4 = x3
    k_point = term1 + term2 + term3 + term4
    
    print(f"Conference key K computed: ({k_point.x}, {k_point.y})")
    print("\n+++++++++++++++++++++++++++++++++++++++++++++")
    
    print("\nVerifying conference key with server...")
    BonusChecker(stuID, k_point.x, k_point.y)
    print("Conference key establishment complete!")
    return k_point


# --- Main ---

def main():
    print("============================================================")
    print("PQXDH EXTENDED SIGNAL PROTOCOL - CLIENT")
    print("============================================================")
    
    if stuID == 0:
        raise ValueError("Please set your student ID in stuID before running.")

    ik_pri, ik_pub = register_identity_if_needed()
    spk_pri, spk_pub = load_spk()
    otks = load_otks()
    pqotks = load_pqotks()
    
    # Auto-register all keys (SPK + OTKs + PQOTKs) if not already present
    if spk_pri is None or not otks or not pqotks:
        spk_pri, spk_pub, otks, pqotks = register_all_keys(ik_pri, ik_pub, reset=False)

    while True:
        print("\n--- Phase 3 Menu ---")
        print("0. Reset Identity Key (requires RCODE)")
        print("1. Register fresh keys (SPK + 10 OTKs + 10 PQOTKs)")
        print("2. Trigger pseudo-client send, then read & reply (PQXDH)")
        print("3. Read inbox only (no pseudo trigger)")
        print("4. Send a manual message")
        print("5. Check status")
        print("6. Show last received messages")
        print("7. Run conference keying")
        print("8. Top-up OTKs/PQOTKs only")
        print("9. Exit")
        choice = input("Enter choice: ").strip()

        if choice == "0":
            reset_identity(ik_pri, ik_pub)
            ik_pri, ik_pub = register_identity_if_needed()
            # After IK reset, register fresh keys
            spk_pri, spk_pub, otks, pqotks = register_all_keys(ik_pri, ik_pub, reset=False)
            
        elif choice == "1":
            # Reset and register fresh SPK + OTKs + PQOTKs
            spk_pri, spk_pub, otks, pqotks = register_all_keys(ik_pri, ik_pub, reset=True)
            
        elif choice == "2":
            # PQXDH flow: trigger pseudo-client, receive 5 messages, send back
            # Matches sample run [7] Receiving + [8] Sending + [9] Status
            if spk_pri is None or not otks or not pqotks:
                spk_pri, spk_pub, otks, pqotks = register_all_keys(ik_pri, ik_pub, reset=False)
            msgs, deleted = receive_messages(ik_pri, ik_pub, spk_pri, otks, pqotks, trigger_pseudo=True)
            send_back_to_pseudo(ik_pri, ik_pub, msgs, deleted)
            # Status check at end (like sample run [9])
            check_status(ik_pri, ik_pub)
            
        elif choice == "3":
            # Read inbox without triggering pseudo-client
            if spk_pri is None or not otks or not pqotks:
                spk_pri, spk_pub, otks, pqotks = register_all_keys(ik_pri, ik_pub, reset=False)
            receive_messages(ik_pri, ik_pub, spk_pri, otks, pqotks, trigger_pseudo=False)
            check_status(ik_pri, ik_pub)
            
        elif choice == "4":
            # Send manual message
            if spk_pri is None or not otks or not pqotks:
                spk_pri, spk_pub, otks, pqotks = register_all_keys(ik_pri, ik_pub, reset=False)
            try:
                target = int(input("Enter receiver ID: ").strip())
            except ValueError:
                print("Invalid ID.")
                continue
            text = input("Enter message text: ")
            try:
                mid = int(input("Enter MSGID (default 1): ") or "1")
            except ValueError:
                mid = 1
            send_manual_message(ik_pri, ik_pub, target, text, msgid=mid, otks=otks, pqotks=pqotks)
            check_status(ik_pri, ik_pub)
            
        elif choice == "5":
            check_status(ik_pri, ik_pub)
            
        elif choice == "6":
            show_latest_messages()
            
        elif choice == "7":
            run_conference_keying(ik_pri, ik_pub)
            
        elif choice == "8":
            # Top-up only (useful after messages consumed some keys)
            if spk_pri is None:
                print("SPK not registered. Use option 1 first.")
                continue
            otks = top_up_otks(ik_pri, ik_pub, spk_pri, otks)
            pqotks = top_up_pqotks(ik_pri, ik_pub, pqotks)
            print("Keys topped up.")
            
        elif choice == "9":
            break
        else:
            print("Invalid choice.")


if __name__ == "__main__":
    main()