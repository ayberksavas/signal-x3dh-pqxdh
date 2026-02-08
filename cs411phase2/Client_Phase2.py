
import json
import os
from typing import Dict, List, Optional, Tuple

import requests
from Crypto import Random
from Crypto.Cipher import AES
from Crypto.Hash import HMAC, SHA256, SHA3_256, SHA3_512
from ecpy.curves import Curve, Point


API_URL = "http://harpoon1.sabanciuniv.edu:9999/"
stuID = 0  # Enter your student ID here
stuIDB = 18007  # Pseudo-client ID

curve = Curve.get_curve("Ed25519")
n = curve.order
P = curve.generator

# Server IK (public)
IKS = Point(
    0x2eef2e2656fb3d8c3c4932c679fbca121c2ea5fe26deecd800bc9311ef06f06,
    0x17a8a7f452068d1157a974abc69cd5ae83d528936b4c1d8dab6095d28eeedcc0,
    curve,
)

# In-memory cache of last decrypted messages
latest_msgs: List[Dict] = []
latest_deleted: List[int] = []

IDENTITY_PATH = "identity_key.txt"
SPK_PATH = "spk_key.txt"
OTK_PATH = "otk_keys.json"


# API wrappers (from basics)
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
        return (
            res["IDB"],
            res["OTKID"],
            res["MSGID"],
            res["MSG"],
            res["IK.X"],
            res["IK.Y"],
            res["EK.X"],
            res["EK.Y"],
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


def SendMsg(idA, idB, otkid, msgid, msg, ikx, iky, ekx, eky):
    mes = {
        "IDA": idA,
        "IDB": idB,
        "OTKID": int(otkid),
        "MSGID": msgid,
        "MSG": msg,
        "IK.X": ikx,
        "IK.Y": iky,
        "EK.X": ekx,
        "EK.Y": eky,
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
            res["KEYID"],
            res["IK.X"],
            res["IK.Y"],
            res["SPK.X"],
            res["SPK.Y"],
            res["SPK.R.X"],
            res["SPK.R.Y"],
            res["SPK.S"],
            res["OTK.X"],
            res["OTK.Y"],
        )
    return (0,) * 10


def Status(stuID_a, R, s):
    mes = {"ID": stuID_a, "R.X": R.x, "R.Y": R.y, "S": s}
    print("Sending message is: ", mes)
    response = requests.get(f"{API_URL}Status", json=mes)
    print(response.json())
    if response.ok:
        res = response.json()
        return res["numMSG"], res["numOTK"], res["StatusMSG"]
    return 0, 0, ""



# Crypto helpers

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
    # Try multiple reasonable encodings in case the server uses different padding/endian
    candidates = []
    candidates.append(_to32(spk_b.x) + _to32(spk_b.y))  # big-endian 32-byte padded
    candidates.append(
        spk_b.x.to_bytes(32, "little") + spk_b.y.to_bytes(32, "little")
    )  # little-endian padded
    candidates.append(
        spk_b.x.to_bytes((spk_b.x.bit_length() + 7) // 8, "big")
        + spk_b.y.to_bytes((spk_b.y.bit_length() + 7) // 8, "big")
    )  # big-endian minimal length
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

    # Integer-to-bytes may drop leading zeros; pad to recover nonce/ct/mac.
    for pad in range(0, 65):  # up to 64 missing bytes to be safe
        msg_bytes = base_bytes.rjust(len(base_bytes) + pad, b"\x00")
        if len(msg_bytes) < 40:  # 8 nonce + 32 mac minimal
            continue
        nonce = msg_bytes[:8]
        mac = msg_bytes[-32:]
        ct = msg_bytes[8:-32]
        # Accept MAC over nonce||ct or ct only.
        mac1 = HMAC.new(khmac, nonce + ct, digestmod=SHA256).digest()
        mac2 = HMAC.new(khmac, ct, digestmod=SHA256).digest()
        if mac1 != mac and mac2 != mac:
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
    # Spec says MAC the ciphertext only.
    mac = HMAC.new(khmac, ct, digestmod=SHA256).digest()
    combined = nonce + ct + mac
    return int.from_bytes(combined, "big"), nonce, ct, mac



# Key persistence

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



# Phase II flows

def register_spk_and_otks(
    ik_pri: int, ik_pub: Point, reset: bool = False, target_count: int = 10
):
    if reset:
        msg = stuID.to_bytes((stuID.bit_length() + 7) // 8, "big")
        R_rst, s_rst = SignGen(msg, ik_pri, ik_pub)
        print("Resetting SPK/OTKs...")
        print("Trying to delete SPK...")
        ResetSPK(R_rst, s_rst)
        print("Trying to delete OTKs...")
        ResetOTK(R_rst, s_rst)

    print("Generating SPK...")
    spk_pri, spk_pub = KeyGen()
    print(f"Private SPK: {spk_pri}")
    print(f"Public SPK.x: {spk_pub.x}")
    print(f"Public SPK.y: {spk_pub.y}")
    spk_msg = _to32(spk_pub.x) + _to32(spk_pub.y)
    R_spk, s_spk = SignGen(spk_msg, ik_pri, ik_pub)
    print("Signature of SPK is:")
    print(f"R= ({hex(R_spk.x)} , {hex(R_spk.y)}) ")
    print(f"s= {s_spk}")
    print("Sending SPK and the signatures to the server via SPKReg() function in json format...")
    if not SPKReg(R_spk, s_spk, spk_pub.x, spk_pub.y):
        raise RuntimeError("SPK registration failed")
    save_spk(spk_pri, spk_pub)

    khmac = generate_hmac_key(spk_pri)
    otks = []
    for i in range(target_count):
        otk_pri, otk_pub = KeyGen()
        print(f"{i}th key generated. Private part={otk_pri}")
        print(f"Public (x coordinate)={otk_pub.x}")
        print(f"Public (y coordinate)={otk_pub.y}")
        hmac_val = HMAC.new(
            khmac, _to32(otk_pub.x) + _to32(otk_pub.y), digestmod=SHA256
        ).hexdigest()
        print("HMAC is calculated and converted with 'hexdigest()': ")
        print(hmac_val)
        if not OTKReg(i, otk_pub.x, otk_pub.y, hmac_val):
            print(f"OTK {i} registration failed.")
            continue
        otks.append({"id": i, "pri": otk_pri, "x": otk_pub.x, "y": otk_pub.y})
    save_otks(otks)
    print("OTK keys were generated successfully!")
    return spk_pri, spk_pub, otks


def top_up_otks(
    ik_pri: int, ik_pub: Point, spk_pri: int, otks: List[Dict], target_count: int = 10
) -> List[Dict]:
    """
    Register additional OTKs to reach target_count without resetting existing keys.
    Keeps KEYID monotonic to avoid collisions with server-held OTKs.
    """
    msg = stuID.to_bytes((stuID.bit_length() + 7) // 8, "big")
    R_sig, s_sig = SignGen(msg, ik_pri, ik_pub)
    _, num_otk, _ = Status(stuID, R_sig, s_sig)
    if num_otk >= target_count:
        return otks

    needed = target_count - num_otk
    khmac = generate_hmac_key(spk_pri)
    max_local = max((o["id"] for o in otks), default=-1)
    # Respect monotonically increasing KEYIDs unless a full reset was done.
    next_id = max(max_local + 1, num_otk)

    for i in range(needed):
        key_id = next_id + i
        otk_pri, otk_pub = KeyGen()
        hmac_val = HMAC.new(
            khmac, _to32(otk_pub.x) + _to32(otk_pub.y), digestmod=SHA256
        ).hexdigest()
        if OTKReg(key_id, otk_pub.x, otk_pub.y, hmac_val):
            otks.append({"id": key_id, "pri": otk_pri, "x": otk_pub.x, "y": otk_pub.y})
        else:
            print(f"OTK {key_id} registration failed.")

    save_otks(otks)
    return otks


def register_identity_if_needed():
    sA, QA = load_identity()
    if sA is not None and QA is not None:
        print("Identity key already present.")
        return sA, QA

    print("Identitiy Key is created.")
    print("Generating Identity Key (IK)...")
    sA, QA = KeyGen()
    print("IKey is a long term key and shouldn't be changed and private part should be kept secret. But this is a sample run, so here is my private IKey: ")
    print(sA)
    print(f"My ID number is {stuID}")
    msg_preview = stuID.to_bytes((stuID.bit_length() + 7) // 8, "big")
    print(f"Converted my ID to bytes in order to sign it: {msg_preview}")
    save_identity(sA, QA)
    print("IK generated and saved locally. Now registering with server...")

    msg = stuID.to_bytes((stuID.bit_length() + 7) // 8, "big")
    R_sig, s_sig = SignGen(msg, sA, QA)
    print("Signature of my ID number is:")
    print(f"R= ({hex(R_sig.x)} , {hex(R_sig.y)}) ")
    print(f"s= {s_sig}")
    print("Sending signature and my IKEY to server via IKRegReq() function in json format")
    ok = IKRegReq(R_sig, s_sig, QA.x, QA.y)
    if not ok:
        raise RuntimeError("IKRegReq failed.")
    try:
        code_input = input("Enter verification code sent by server: ").strip()
        code = int(code_input)
    except Exception:
        raise RuntimeError("Invalid verification code input.")
    if not IKRegVerify(code):
        raise RuntimeError("IKRegVerify failed.")
    print("Identity registered successfully.")
    return sA, QA


def reset_identity(ik_pri: int, ik_pub: Point):
    # Reset IK using stored rcode if available, else prompt
    try:
        rcode_input = input("Enter your reset code (RCODE): ").strip()
        rcode = int(rcode_input)
    except Exception:
        print("Invalid reset code input.")
        return
    print("Trying to delete Identity Key...")
    if ResetIK(rcode):
        if os.path.exists(IDENTITY_PATH):
            os.remove(IDENTITY_PATH)
        if os.path.exists(SPK_PATH):
            os.remove(SPK_PATH)
        if os.path.exists(OTK_PATH):
            os.remove(OTK_PATH)
        print("Identity key reset; local files removed.")
        print("Please restart the program to register a new identity.")
        exit(0)


def get_session_key_receiver(
    sender_ik: Point, sender_ek: Point, spk_pri: int, otk_pri: int, ik_pri: int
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
        + b"WhatsUpDoc"
    )
    return SHA3_256.new(U).digest()


def get_session_key_sender(
    ik_pri: int, spk_b: Point, ik_b: Point, otk_b: Point, ek_pri: int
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
        + b"WhatsUpDoc"
    )
    return SHA3_256.new(U).digest()


def receive_messages(
    ik_pri: int,
    ik_pub: Point,
    spk_pri: int,
    otks: List[Dict],
    trigger_pseudo: bool = False,
):
    msg_bytes = stuID.to_bytes((stuID.bit_length() + 7) // 8, "big")
    R_sig, s_sig = SignGen(msg_bytes, ik_pri, ik_pub)
    if trigger_pseudo:
        PseudoSendMsg(R_sig, s_sig)

    otk_lookup = {o["id"]: o for o in otks}
    fetched = []
    for _ in range(5):
        res = ReqMsg(R_sig, s_sig)
        if not res:
            break
        idb, otkid, msgid, msg_int, ikx, iky, ekx, eky = res
        sender_ik = Point(ikx, iky, curve)
        sender_ek = Point(ekx, eky, curve)
        print(f"I got the {msgid-1}th message from client {idb}: ")
        print(f" {msg_int}")
        print("Converting message to bytes to decrypt it...")
        print("Converted message is:")
        print(f" {msg_int.to_bytes((msg_int.bit_length()+7)//8, 'big')}")
        fetched.append(
            {
                "idb": idb,
                "otkid": otkid,
                "msgid": msgid,
                "msg": msg_int,
                "sender_ik": sender_ik,
                "sender_ek": sender_ek,
            }
        )

    if not fetched:
        print("Inbox is empty.")
        return [], []

    # Group by (otk, sender_ik, sender_ek) so each message block uses its own KS/KDF
    def _group_key(m):
        return (
            m["otkid"],
            m["sender_ik"].x,
            m["sender_ik"].y,
            m["sender_ek"].x,
            m["sender_ek"].y,
        )

    results = []
    for key in {tuple(_group_key(m)) for m in fetched}:
        # Collect and sort messages for this block
        block_msgs = sorted(
            [m for m in fetched if tuple(_group_key(m)) == key],
            key=lambda x: x["msgid"],
        )
        otkid = block_msgs[0]["otkid"]
        otk_entry = otk_lookup.get(otkid)
        if otk_entry is None:
            print(f"OTK {otkid} private part not found locally; skipping block.")
            continue
        ks = get_session_key_receiver(
            block_msgs[0]["sender_ik"],
            block_msgs[0]["sender_ek"],
            spk_pri,
            otk_entry["pri"],
            ik_pri,
        )
        kdf_key = ks
        for m in block_msgs:
            kenc, khmac, kdf_key = kdf_chain(kdf_key)
            print("Generating the key Ks, Kenc, & Khmac and then the HMAC value ..")
            ok, dec, used_nonce, used_ct, used_mac = decrypt_and_verify(m["msg"], kenc, khmac)
            if used_mac:
                print(f"HMAC is:  {used_mac}")
            if ok:
                print("HMAC value is verified")
                print(f"The collected plaintext:  {dec}")
                print("Saving the collected plaintext somewhere ")
            else:
                print("HMAC value couldn't be verified")
            results.append(
                {
                    "msgid": m["msgid"],
                    "plaintext": dec,
                    "valid": ok,
                    "idb": m["idb"],
                }
            )
            # Only notify pseudo-client checker if the sender is the pseudo-client
            if m["idb"] == stuIDB:
                Checker(stuID, m["idb"], m["msgid"], dec if ok else "INVALIDHMAC")

    # Fetch deletion list only when every message is from the pseudo-client (18007)
    deleted = []
    sender_ids = {r["idb"] for r in results}
    if sender_ids == {stuIDB}:
        deleted = ReqDelMsg(R_sig, s_sig)
        if deleted is None:
            deleted = []
    else:
        deleted = []
        if sender_ids:
            print("(Messages from another student - deletion tracking not available)\n")

    for r in results:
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


def send_back_to_pseudo(ik_pri: int, ik_pub: Point, msgs: List[Dict], deleted: List[int]):
    valid_msgs = [
        m
        for m in msgs
        if m["valid"] and m["msgid"] not in deleted and m["plaintext"] != "INVALIDHMAC"
    ]
    if not valid_msgs:
        print("No valid messages to send back.")
        return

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
    ) = ReqKeyBundle(stuID, stuIDB, R_sig, s_sig)

    ik_b = Point(ikx, iky, curve)
    spk_b = Point(spkx, spky, curve)
    spk_R = Point(spk_rx, spk_ry, curve)
    if not SignVer_flexible(spk_b, spk_R, spk_s, ik_b):
        raise RuntimeError("SPK signature from receiver failed verification.")
    print("Verifying the server's SPK...")
    print(f"Is SPK verified? {True}")

    otk_b = Point(otk_x, otk_y, curve)
    ek_pri, ek_pub = KeyGen()
    ks = get_session_key_sender(ik_pri, spk_b, ik_b, otk_b, ek_pri)

    kdf_key = ks
    for m in valid_msgs:
        print("Get a message from the inbox... ")
        print(f"Message with MSGID {m['msgid']} will be sent back:  {m['plaintext']}")
        print("Generating the KDF chain for the encryption and the MAC value generation...")
        print("Generating session key...")
        kenc, khmac, kdf_key = kdf_chain(kdf_key)
        msg_int, _, _, _ = encrypt_and_mac(m["plaintext"], kenc, khmac)
        print("Sending the message to the server, so it would deliver it to pseudo-client/user whenever it is active ...")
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
        )


def send_manual_message(ik_pri: int, ik_pub: Point, target_id: int, plaintext: str, msgid: int = 1):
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
    ) = ReqKeyBundle(stuID, target_id, R_sig, s_sig)

    # If receiver has no OTKs or server returned invalid data, abort gracefully
    if (
        otk_id == 0
        and ikx == 0
        and iky == 0
        and spkx == 0
        and spky == 0
        and spk_rx == 0
        and spk_ry == 0
        and spk_s == 0
        and otk_x == 0
        and otk_y == 0
    ):
        print("Receiver has no OTK registered. If this is your own ID, run menu option 1 to register SPK/OTKs, then retry.")
        return

    try:
        ik_b = Point(ikx, iky, curve)
        spk_b = Point(spkx, spky, curve)
        spk_R = Point(spk_rx, spk_ry, curve)
        otk_b = Point(otk_x, otk_y, curve)
    except Exception:
        print("Invalid key bundle received (possibly no OTKs on receiver). Register fresh SPK/OTKs and retry.")
        return

    print("Verifying the server's SPK...")
    if not SignVer_flexible(spk_b, spk_R, spk_s, ik_b):
        raise RuntimeError("SPK signature from receiver failed verification.")
    print(f"Is SPK verified? {True}")

    ek_pri, ek_pub = KeyGen()
    ks = get_session_key_sender(ik_pri, spk_b, ik_b, otk_b, ek_pri)
    kenc, khmac, _ = kdf_chain(ks)
    msg_int, _, _, _ = encrypt_and_mac(plaintext, kenc, khmac)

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
    )


def check_status(ik_pri: int, ik_pub: Point):
    msg = stuID.to_bytes((stuID.bit_length() + 7) // 8, "big")
    R_sig, s_sig = SignGen(msg, ik_pri, ik_pub)
    nmsg, notk, status = Status(stuID, R_sig, s_sig)
    print(f"You have {nmsg} unread messages.")
    print(f"You have {notk} OTKs left.")
    print(status)


def show_latest_messages():
    if not latest_msgs:
        print("No messages cached. Receive first.")
        return
    deleted_set = set(latest_deleted)
    for r in sorted(latest_msgs, key=lambda x: x["msgid"]):
        status = "Read" if r["valid"] and r["msgid"] not in deleted_set else "Deleted/Invalid"
        print(f"Message {r['msgid']}: {r['plaintext']} ({status})")


def main():
    if stuID == 0:
        raise ValueError("Please set your student ID in stuID before running.")

    ik_pri, ik_pub = register_identity_if_needed()

    spk_pri, spk_pub = load_spk()
    otks = load_otks()
    if spk_pri is None or not otks:
        spk_pri, spk_pub, otks = register_spk_and_otks(ik_pri, ik_pub, reset=False)

    while True:
        print("\n--- Menu ---")
        print("0. Reset Identity Key (requires RCODE)")
        print("1. Register fresh SPK and OTKs (reset)")
        print("2. Read inbox (no pseudo trigger)")
        print("3. Trigger pseudo-client send, then read & reply")
        print("4. Send a manual message")
        print("5. Check status")
        print("6. Show last received messages")
        print("7. Exit")
        choice = input("Enter choice: ").strip()

        if choice == "0":
            reset_identity(ik_pri, ik_pub)
            # After reset, force re-registration of IK
            ik_pri, ik_pub = register_identity_if_needed()
            spk_pri, spk_pub, otks = register_spk_and_otks(ik_pri, ik_pub, reset=True)
        elif choice == "1":
            spk_pri, spk_pub, otks = register_spk_and_otks(ik_pri, ik_pub, reset=True)
        elif choice == "2":
            if spk_pri is None or not otks:
                spk_pri, spk_pub, otks = register_spk_and_otks(ik_pri, ik_pub, reset=True)
            otks = top_up_otks(ik_pri, ik_pub, spk_pri, otks)
            receive_messages(ik_pri, ik_pub, spk_pri, otks, trigger_pseudo=False)
            otks = top_up_otks(ik_pri, ik_pub, spk_pri, otks)
        elif choice == "3":
            if spk_pri is None or not otks:
                spk_pri, spk_pub, otks = register_spk_and_otks(ik_pri, ik_pub, reset=True)
            otks = top_up_otks(ik_pri, ik_pub, spk_pri, otks)
            msgs, deleted = receive_messages(ik_pri, ik_pub, spk_pri, otks, trigger_pseudo=True)
            send_back_to_pseudo(ik_pri, ik_pub, msgs, deleted)
            otks = top_up_otks(ik_pri, ik_pub, spk_pri, otks)
        elif choice == "4":
            if spk_pri is None or not otks:
                spk_pri, spk_pub, otks = register_spk_and_otks(ik_pri, ik_pub, reset=True)
            otks = top_up_otks(ik_pri, ik_pub, spk_pri, otks)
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
            send_manual_message(ik_pri, ik_pub, target, text, msgid=mid)
            otks = top_up_otks(ik_pri, ik_pub, spk_pri, otks)
        elif choice == "5":
            check_status(ik_pri, ik_pub)
        elif choice == "6":
            show_latest_messages()
        elif choice == "7":
            break
        else:
            print("Invalid choice.")


if __name__ == "__main__":
    main()

