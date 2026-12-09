import os

# NIST FIPS 197 Standart S-Box Tablosu (256 byte)
S_BOX = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
]

# Ters S-Box (Şifre Çözme - InvSubBytes için)
INV_S_BOX = [0] * 256
for idx, val in enumerate(S_BOX):
    INV_S_BOX[val] = idx

# Round Sabitleri (Rcon - AES-128 için ilk 10 tur)
RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]


def xtime(a: int) -> int:
    """GF(2^8) sonlu cisminde 0x02 ile çarpma işlemi."""
    return (((a << 1) ^ 0x1B) & 0xFF) if (a & 0x80) else ((a << 1) & 0xFF)


def gf_mul(a: int, b: int) -> int:
    """GF(2^8) sonlu cisminde iki baytın çarpımı (MixColumns için)."""
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        a = xtime(a)
        b >>= 1
    return res


def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    """Veriyi 16 baytın katı olacak şekilde PKCS#7 standardı ile doldurur."""
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def pkcs7_unpad(data: bytes, block_size: int = 16) -> bytes:
    """PKCS#7 dolgusunu doğrular ve kaldırır."""
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size or data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("Geçersiz PKCS#7 padding!")
    return data[:-pad_len]


class ManualAES128:
    """Hiçbir harici kriptografi kütüphanesi kullanmadan AES-128 uygulaması."""

    def __init__(self, key: bytes):
        if len(key) != 16:
            raise ValueError("AES-128 için anahtar tam 16 bayt (128 bit) olmalıdır.")
        self.key = key
        self.round_keys = self._key_expansion(key)

    def _key_expansion(self, key: bytes) -> list[list[list[int]]]:
        """16 baytlık anahtardan 11 adet 4x4 tur anahtarı (Round Key) üretir."""
        key_words = [list(key[i:i + 4]) for i in range(0, 16, 4)]

        for i in range(4, 44):
            temp = list(key_words[i - 1])
            if i % 4 == 0:
                # RotWord + SubWord + Rcon
                temp = temp[1:] + temp[:1]
                temp = [S_BOX[b] for b in temp]
                temp[0] ^= RCON[(i // 4) - 1]
            key_words.append([key_words[i - 4][j] ^ temp[j] for j in range(4)])

        # 44 kelimeyi 11 adet 4x4 durum matrisine (sütun öncelikli) dönüştür
        round_keys = []
        for r in range(11):
            matrix = [[0] * 4 for _ in range(4)]
            for col in range(4):
                for row in range(4):
                    matrix[row][col] = key_words[r * 4 + col][row]
            round_keys.append(matrix)
        return round_keys

    @staticmethod
    def _bytes_to_state(block: bytes) -> list[list[int]]:
        """16 baytlık bloğu 4x4 sütun-öncelikli state matrisine çevirir."""
        state = [[0] * 4 for _ in range(4)]
        for i in range(16):
            state[i % 4][i // 4] = block[i]
        return state

    @staticmethod
    def _state_to_bytes(state: list[list[int]]) -> bytes:
        """4x4 state matrisini tekrar 16 baytlık diziye çevirir."""
        out = bytearray(16)
        for col in range(4):
            for row in range(4):
                out[col * 4 + row] = state[row][col]
        return bytes(out)

    @staticmethod
    def _add_round_key(state: list[list[int]], round_key: list[list[int]]) -> None:
        for r in range(4):
            for c in range(4):
                state[r][c] ^= round_key[r][c]

    @staticmethod
    def _sub_bytes(state: list[list[int]]) -> None:
        for r in range(4):
            for c in range(4):
                state[r][c] = S_BOX[state[r][c]]

    @staticmethod
    def _inv_sub_bytes(state: list[list[int]]) -> None:
        for r in range(4):
            for c in range(4):
                state[r][c] = INV_S_BOX[state[r][c]]

    @staticmethod
    def _shift_rows(state: list[list[int]]) -> None:
        for r in range(1, 4):
            state[r] = state[r][r:] + state[r][:r]

    @staticmethod
    def _inv_shift_rows(state: list[list[int]]) -> None:
        for r in range(1, 4):
            state[r] = state[r][-r:] + state[r][:-r]

    @staticmethod
    def _mix_columns(state: list[list[int]]) -> None:
        for c in range(4):
            s0, s1, s2, s3 = state[0][c], state[1][c], state[2][c], state[3][c]
            state[0][c] = gf_mul(0x02, s0) ^ gf_mul(0x03, s1) ^ s2 ^ s3
            state[1][c] = s0 ^ gf_mul(0x02, s1) ^ gf_mul(0x03, s2) ^ s3
            state[2][c] = s0 ^ s1 ^ gf_mul(0x02, s2) ^ gf_mul(0x03, s3)
            state[3][c] = gf_mul(0x03, s0) ^ s1 ^ s2 ^ gf_mul(0x02, s3)

    @staticmethod
    def _inv_mix_columns(state: list[list[int]]) -> None:
        for c in range(4):
            s0, s1, s2, s3 = state[0][c], state[1][c], state[2][c], state[3][c]
            state[0][c] = gf_mul(0x0E, s0) ^ gf_mul(0x0B, s1) ^ gf_mul(0x0D, s2) ^ gf_mul(0x09, s3)
            state[1][c] = gf_mul(0x09, s0) ^ gf_mul(0x0E, s1) ^ gf_mul(0x0B, s2) ^ gf_mul(0x0D, s3)
            state[2][c] = gf_mul(0x0D, s0) ^ gf_mul(0x09, s1) ^ gf_mul(0x0E, s2) ^ gf_mul(0x0B, s3)
            state[3][c] = gf_mul(0x0B, s0) ^ gf_mul(0x0D, s1) ^ gf_mul(0x09, s2) ^ gf_mul(0x0E, s3)

    def encrypt_block(self, block: bytes) -> bytes:
        """Tek bir 16 baytlık bloğu 10 tur AES-128 ile şifreler."""
        state = self._bytes_to_state(block)

        # Başlangıç turu (Round 0)
        self._add_round_key(state, self.round_keys[0])

        # Ana 9 tur (Round 1..9)
        for r in range(1, 10):
            self._sub_bytes(state)
            self._shift_rows(state)
            self._mix_columns(state)
            self._add_round_key(state, self.round_keys[r])

        # Son tur (Round 10 - MixColumns uygulanmaz)
        self._sub_bytes(state)
        self._shift_rows(state)
        self._add_round_key(state, self.round_keys[10])

        return self._state_to_bytes(state)

    def decrypt_block(self, block: bytes) -> bytes:
        """Tek bir 16 baytlık şifreli bloğu 10 ters tur ile çözer."""
        state = self._bytes_to_state(block)

        self._add_round_key(state, self.round_keys[10])
        self._inv_shift_rows(state)
        self._inv_sub_bytes(state)

        for r in range(9, 0, -1):
            self._add_round_key(state, self.round_keys[r])
            self._inv_mix_columns(state)
            self._inv_shift_rows(state)
            self._inv_sub_bytes(state)

        self._add_round_key(state, self.round_keys[0])
        return self._state_to_bytes(state)

    def encrypt_cbc(self, plaintext: bytes, iv: bytes) -> bytes:
        """PKCS#7 padding uygulayarak CBC modunda şifreleme yapar."""
        if len(iv) != 16:
            raise ValueError("CBC modu için IV 16 bayt olmalıdır.")
        padded = pkcs7_pad(plaintext, 16)
        ciphertext = bytearray()
        prev_block = iv

        for i in range(0, len(padded), 16):
            block = bytes(a ^ b for a, b in zip(padded[i:i + 16], prev_block))
            encrypted_block = self.encrypt_block(block)
            ciphertext.extend(encrypted_block)
            prev_block = encrypted_block

        return bytes(ciphertext)

    def decrypt_cbc(self, ciphertext: bytes, iv: bytes) -> bytes:
        """CBC modunda şifre çözer ve PKCS#7 dolgusunu kaldırır."""
        if len(iv) != 16 or len(ciphertext) % 16 != 0:
            raise ValueError("Geçersiz IV veya şifreli veri uzunluğu.")
        padded_plain = bytearray()
        prev_block = iv

        for i in range(0, len(ciphertext), 16):
            curr_block = ciphertext[i:i + 16]
            decrypted_block = self.decrypt_block(curr_block)
            plain_block = bytes(a ^ b for a, b in zip(decrypted_block, prev_block))
            padded_plain.extend(plain_block)
            prev_block = curr_block

        return pkcs7_unpad(bytes(padded_plain), 16)


def compare_manual_and_library():
    """Raporun 5. Bölümü için manuel AES ile kütüphaneli AES çıktısını karşılaştırır."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    nonce = bytes.fromhex("000102030405060708090a0b")  # GCM için 12 bayt
    sample_text = "KTU Kriptoloji Projesi - AES-128 Test Mesaji".encode("utf-8")

    # 1. Manuel AES-128 (CBC + PKCS#7 Padding)
    manual_aes = ManualAES128(key)
    manual_cipher = manual_aes.encrypt_cbc(sample_text, iv)
    manual_decrypted = manual_aes.decrypt_cbc(manual_cipher, iv)

    # 2. Kütüphaneli AES-128 (Aynı CBC + PKCS#7 parametreleriyle doğrulama)
    cipher_cbc = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher_cbc.encryptor()
    lib_cbc_cipher = encryptor.update(pkcs7_pad(sample_text, 16)) + encryptor.finalize()

    # 3. Ağ Uygulamasında Kullanılan Kütüphaneli AES-128-GCM (Padding yok, 12B Nonce + 16B Tag)
    aesgcm = AESGCM(key)
    lib_gcm_cipher = aesgcm.encrypt(nonce, sample_text, None)

    print("=== MANUEL AES-128 vs KÜTÜPHANELİ AES KARŞILAŞTIRMASI ===")
    print(f"Girdi Metni ({len(sample_text)} bayt) : {sample_text.decode('utf-8')}")
    print(f"Anahtar (128-bit)         : {key.hex()}")
    print(f"IV (CBC - 16 bayt)        : {iv.hex()}\n")

    print(f"[1] Manuel AES-128-CBC    ({len(manual_cipher)} bayt): {manual_cipher.hex()}")
    print(f"[2] Kütüphane AES-128-CBC ({len(lib_cbc_cipher)} bayt): {lib_cbc_cipher.hex()}")
    print(f"--> Aynı Mod/IV/Padding Eşleşmesi : {'BAŞARILI (Birebir Aynı)' if manual_cipher == lib_cbc_cipher else 'FARKLI'}")
    print(f"--> Manuel Şifre Çözme Doğrulama  : {manual_decrypted.decode('utf-8')}\n")

    print(f"[3] Ağdaki AES-128-GCM    ({len(lib_gcm_cipher)} bayt): {lib_gcm_cipher.hex()}")
    print("    (Not: GCM modu stream mantığıyla çalıştığı için padding eklemez,")
    print(f"     ancak sonuna 16 baytlık doğrulama etiketi/MAC ekler: {len(sample_text)} + 16 = {len(lib_gcm_cipher)} bayt)")


if __name__ == "__main__":
    compare_manual_and_library()