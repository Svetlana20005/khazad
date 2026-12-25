# KHAZAD
import hmac
import os
import random


# 1. S-бокс (Table 5) и MDS-матрица
SBOX = [
    0xBA, 0x54, 0x2F, 0x74, 0x53, 0xD3, 0xD2, 0x4D, 0x50, 0xAC, 0x8D, 0xBF, 0x70, 0x52, 0x9A, 0x4C,
    0xEA, 0xD5, 0x97, 0xD1, 0x33, 0x51, 0x5B, 0xA6, 0xDE, 0x48, 0xA8, 0x99, 0xDB, 0x32, 0xB7, 0xFC,
    0xE3, 0x9E, 0x91, 0x9B, 0xE2, 0xBB, 0x41, 0x6E, 0xA5, 0xCB, 0x6B, 0x95, 0xA1, 0xF3, 0xB1, 0x02,
    0xCC, 0xC4, 0x1D, 0x14, 0xC3, 0x63, 0xDA, 0x5D, 0x5F, 0xDC, 0x7D, 0xCD, 0x7F, 0x5A, 0x6C, 0x5C,
    0xF7, 0x26, 0xFF, 0xED, 0xE8, 0x9D, 0x6F, 0x8E, 0x19, 0xA0, 0xF0, 0x89, 0x0F, 0x07, 0xAF, 0xFB,
    0x08, 0x15, 0x0D, 0x04, 0x01, 0x64, 0xDF, 0x76, 0x79, 0xDD, 0x3D, 0x16, 0x3F, 0x37, 0x6D, 0x38,
    0xB9, 0x73, 0xE9, 0x35, 0x55, 0x71, 0x7B, 0x8C, 0x72, 0x88, 0xF6, 0x2A, 0x3E, 0x5E, 0x27, 0x46,
    0x0C, 0x65, 0x68, 0x61, 0x03, 0xC1, 0x57, 0xD6, 0xD9, 0x58, 0xD8, 0x66, 0xD7, 0x3A, 0xC8, 0x3C,
    0xFA, 0x96, 0xA7, 0x98, 0xEC, 0xB8, 0xC7, 0xAE, 0x69, 0x4B, 0xAB, 0xA9, 0x67, 0x0A, 0x47, 0xF2,
    0xB5, 0x22, 0xE5, 0xEE, 0xBE, 0x2B, 0x81, 0x12, 0x83, 0x1B, 0x0E, 0x23, 0xF5, 0x45, 0x21, 0xCE,
    0x49, 0x2C, 0xF9, 0xE6, 0xB6, 0x28, 0x17, 0x82, 0x1A, 0x8B, 0xFE, 0x8A, 0x09, 0xC9, 0x87, 0x4E,
    0xE1, 0x2E, 0xE4, 0xE0, 0xEB, 0x90, 0xA4, 0x1E, 0x85, 0x60, 0x00, 0x25, 0xF4, 0xF1, 0x94, 0x0B,
    0xE7, 0x75, 0xEF, 0x34, 0x31, 0xD4, 0xD0, 0x86, 0x7E, 0xAD, 0xFD, 0x29, 0x30, 0x3B, 0x9F, 0xF8,
    0xC6, 0x13, 0x06, 0x05, 0xC5, 0x11, 0x77, 0x7C, 0x7A, 0x78, 0x36, 0x1C, 0x39, 0x59, 0x18, 0x56,
    0xB3, 0xB0, 0x24, 0x20, 0xB2, 0x92, 0xA3, 0xC0, 0x44, 0x62, 0x10, 0xB4, 0x84, 0x43, 0x93, 0xC2,
    0x4A, 0xBD, 0x8F, 0x2D, 0xBC, 0x9C, 0x6A, 0x40, 0xCF, 0xA2, 0x80, 0x4F, 0x1F, 0xCA, 0xAA, 0x42,
]

MDS = [
    [0x01, 0x03, 0x04, 0x05, 0x06, 0x08, 0x0B, 0x07],
    [0x03, 0x01, 0x05, 0x04, 0x08, 0x06, 0x07, 0x0B],
    [0x04, 0x05, 0x01, 0x03, 0x0B, 0x07, 0x06, 0x08],
    [0x05, 0x04, 0x03, 0x01, 0x07, 0x0B, 0x08, 0x06],
    [0x06, 0x08, 0x0B, 0x07, 0x01, 0x03, 0x04, 0x05],
    [0x08, 0x06, 0x07, 0x0B, 0x03, 0x01, 0x05, 0x04],
    [0x0B, 0x07, 0x06, 0x08, 0x04, 0x05, 0x01, 0x03],
    [0x07, 0x0B, 0x08, 0x06, 0x05, 0x04, 0x03, 0x01],
]

R = 8
BLOCK = 8   # 64 бита
KEYLEN = 16 # 128 бит

# 2. GF(2^8) и компоненты раунда
def gf_mul(a, b):
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1D
        b >>= 1
    return res

def gamma(state):
    return bytes(SBOX[b] for b in state)

def theta(state):
    out = []
    for i in range(8):
        acc = 0
        for j in range(8):
            acc ^= gf_mul(MDS[i][j], state[j])
        out.append(acc)
    return bytes(out)

def sigma(state, key):
    return bytes(a ^ b for a, b in zip(state, key))

def rho(state, key):
    return sigma(theta(gamma(state)), key)

# 3. Key schedule
def round_constants():
    return [bytes(SBOX[8 * r + i] for i in range(8)) for r in range(R + 1)]

def key_schedule(key):
    assert len(key) == KEYLEN
    Km2, Km1 = key[:8], key[8:]
    cs = round_constants()
    K = [Km2, Km1]
    for r in range(R + 1):
        Kr = rho(K[-1], cs[r])
        Kr = bytes(a ^ b for a, b in zip(Kr, K[-2]))
        K.append(Kr)
    return K[2:]  # K^0..K^R

# 4. Шифр/дешифр блока
def encrypt_block(block, rk):
    state = sigma(block, rk[0])
    for r in range(1, R):
        state = rho(state, rk[r])
    state = gamma(state)
    state = sigma(state, rk[R])
    return state

def decrypt_block(block, rk):
    bar = [None] * (R + 1)
    bar[0], bar[R] = rk[R], rk[0]
    for r in range(1, R):
        bar[r] = theta(rk[R - r])
    return encrypt_block(block, bar)

# 5. CBC + PKCS#7
def pkcs7_pad(data, block_size=BLOCK):
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len]) * pad_len

def pkcs7_unpad(data, block_size=BLOCK):
    if not data or len(data) % block_size != 0:
        raise ValueError("Некорректная длина данных")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size or data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("Некорректный")
    return data[:-pad_len]

def cbc_encrypt(plaintext, key, iv=None):
    if iv is None:
        iv = os.urandom(BLOCK)
    rk = key_schedule(key)
    data = pkcs7_pad(plaintext)
    out = bytearray()
    prev = iv
    for i in range(0, len(data), BLOCK):
        block = bytes(a ^ b for a, b in zip(data[i:i+BLOCK], prev))
        ct = encrypt_block(block, rk)
        out.extend(ct)
        prev = ct
    return iv + bytes(out)

def cbc_decrypt(ciphertext, key):
    if len(ciphertext) < BLOCK or (len(ciphertext) - BLOCK) % BLOCK != 0:
        raise ValueError("Некорректная длина шифртекста")
    iv = ciphertext[:BLOCK]
    rk = key_schedule(key)
    out = bytearray()
    prev = iv
    for i in range(BLOCK, len(ciphertext), BLOCK):
        ct = ciphertext[i:i+BLOCK]
        pt = bytes(a ^ b for a, b in zip(decrypt_block(ct, rk), prev))
        out.extend(pt)
        prev = ct
    return pkcs7_unpad(bytes(out))

# 6. Хеш Дэвиса-Мейера + Merkle-Damgard
H0 = bytes(8)  # 64-битный начальный вектор

def _key_from_block(block):
    """Блок сообщения 8 байт -> ключ 16 байт (дополнение нулями)."""
    return block + bytes(8)

def khazad_hash(data):
    # Merkle-Damgard strengthening: 0x80 + нули + длина (8 байт)
    msg = bytearray(data)
    msg.append(0x80)
    while len(msg) % BLOCK != 0:
        msg.append(0x00)
    msg += len(data).to_bytes(8, 'big')
    h = H0
    for i in range(0, len(msg), BLOCK):
        block = bytes(msg[i:i+BLOCK])
        rk = key_schedule(_key_from_block(block))
        h = bytes(a ^ b for a, b in zip(encrypt_block(h, rk), h))
    return h

# 7. Лавинный эффект
def count_bits(b):
    return sum(bin(x).count('1') for x in b)

# 8. Тесты
def test_vectors():
    key = bytes.fromhex("80000000000000000000000000000000")
    pt = bytes.fromhex("0000000000000000")
    expected = "49a4ce32ac190e3f"
    rk = key_schedule(key)
    ct = encrypt_block(pt, rk)
    print("Тестовый вектор:", ct.hex(), "OK" if ct.hex() == expected else "FAIL")
    assert ct.hex() == expected

# A. Усреднённый лавинный эффект
def avalanche_avg(n=200, seed=42):
    random.seed(seed)
    total_bits = BLOCK * 8
    sum_text = 0
    sum_key = 0
    for _ in range(n):
        key = bytes(random.getrandbits(8) for _ in range(KEYLEN))
        pt = bytes(random.getrandbits(8) for _ in range(BLOCK))
        rk = key_schedule(key)
        ct0 = encrypt_block(pt, rk)

        # меняем 1 случайный бит в тексте
        pt1 = bytearray(pt)
        bit = random.randrange(total_bits)
        pt1[bit // 8] ^= (1 << (bit % 8))
        ct1 = encrypt_block(bytes(pt1), rk)
        sum_text += count_bits(bytes(a ^ b for a, b in zip(ct0, ct1)))

        # меняем 1 случайный бит в ключе
        key1 = bytearray(key)
        bit = random.randrange(KEYLEN * 8)
        key1[bit // 8] ^= (1 << (bit % 8))
        rk1 = key_schedule(bytes(key1))
        ct2 = encrypt_block(pt, rk1)
        sum_key += count_bits(bytes(a ^ b for a, b in zip(ct0, ct2)))

    avg_text = sum_text / n
    avg_key = sum_key / n
    print(f"Лавинный эффект (текст, среднее по {n}): {avg_text:.2f}/{total_bits} = {100*avg_text/total_bits:.2f}%")
    print(f"Лавинный эффект (ключ,  среднее по {n}): {avg_key:.2f}/{total_bits} = {100*avg_key/total_bits:.2f}%")

# B. Encrypt-then-MAC для файлов
# Формат: IV (8) || ciphertext (кратно 8) || MAC (16)
MAC_LEN = 16

def hmac_khazad_16(key, msg):
    """HMAC на базе khazad_hash, усечённый/расширенный до 16 байт.
    khazad_hash возвращает 8 байт; для MAC берём два независимых хеша
    с разными opad-константами, чтобы получить 16 байт."""
    if len(key) > BLOCK:
        key = khazad_hash(key)
    key = key.ljust(BLOCK, b'\x00')
    ipad = bytes(b ^ 0x36 for b in key)
    opad = bytes(b ^ 0x5C for b in key)
    inner = khazad_hash(ipad + msg)
    h1 = khazad_hash(opad + inner)
    # второй блок MAC с другой константой
    opad2 = bytes(b ^ 0x5D for b in key)
    h2 = khazad_hash(opad2 + inner)
    return h1 + h2  # 16 байт

def encrypt_file_authenticated(data, key):
    iv = os.urandom(BLOCK)
    rk = key_schedule(key)
    padded = pkcs7_pad(data)
    out = bytearray()
    prev = iv
    for i in range(0, len(padded), BLOCK):
        block = bytes(a ^ b for a, b in zip(padded[i:i+BLOCK], prev))
        ct = encrypt_block(block, rk)
        out.extend(ct)
        prev = ct
    ciphertext = bytes(out)
    mac = hmac_khazad_16(key, iv + ciphertext)
    return iv + ciphertext + mac

def decrypt_file_authenticated(blob, key):
    if len(blob) < BLOCK + BLOCK + MAC_LEN:
        raise ValueError("Файл слишком короткий")
    iv = blob[:BLOCK]
    mac = blob[-MAC_LEN:]
    ciphertext = blob[BLOCK:-MAC_LEN]
    if len(ciphertext) % BLOCK != 0 or len(ciphertext) == 0:
        raise ValueError("Некорректная длина шифртекста")
    expected_mac = hmac_khazad_16(key, iv + ciphertext)
    if not hmac.compare_digest(mac, expected_mac):
        raise ValueError("ЦЕЛОСТНОСТЬ НАРУШЕНА: MAC не совпадает. Файл повреждён или изменён.")
    rk = key_schedule(key)
    out = bytearray()
    prev = iv
    for i in range(0, len(ciphertext), BLOCK):
        ct = ciphertext[i:i+BLOCK]
        pt = bytes(a ^ b for a, b in zip(decrypt_block(ct, rk), prev))
        out.extend(pt)
        prev = ct
    return pkcs7_unpad(bytes(out))


if __name__ == "__main__":
    print("=== 1. Тестовый вектор ===")
    test_vectors()

    print("\n=== 2. Лавинный эффект (усреднённый) ===")
    avalanche_avg(200)

    print("\n=== 3. Файл: Encrypt-then-MAC ===")
    key = bytes.fromhex("000102030405060708090A0B0C0D0E0F")
    data = b"Hello, Khazad! This is a test file for CBC mode." * 10

    blob = encrypt_file_authenticated(data, key)
    open("test.enc", "wb").write(blob)
    print("Зашифровано, размер:", len(blob), "байт")

    dec = decrypt_file_authenticated(blob, key)
    print("Расшифровка совпадает:", dec == data)

    print("\n=== 4. Обнаружение порчи 1 байта ===")
    bad = bytearray(blob)
    bad[BLOCK] ^= 0x01  # портим 1 байт в ciphertext
    try:
        decrypt_file_authenticated(bytes(bad), key)
        print("ОШИБКА: порча не обнаружена")
    except ValueError as e:
        print("Обнаружено:", e)