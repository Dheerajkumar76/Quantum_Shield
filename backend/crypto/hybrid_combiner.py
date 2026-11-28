"""
QuantumShield Hybrid Cryptographic Combiner
============================================
Combines classical X25519 Diffie-Hellman with Post-Quantum ML-KEM-768
conforming to IETF Hybrid KEM principles (draft-ietf-tls-hybrid-design,
RFC 9180 HPKE combiner semantics, and NIST SP 800-227 recommendations).

Combiner (v1.1, X-Wing style):
    ikm  = ss_mlkem || ss_x25519
    info = LABEL || ct_x25519 (ephemeral pk) || pk_x25519 (recipient) || ct_mlkem
    K    = HKDF-SHA-256(salt=HYBRID_SALT, ikm, info)
Binding the recipient's X25519 public key follows X-Wing (Barbosa et al., 2024):
the classical DH output alone does not commit to the recipient key, so it must
be fed into the KDF for the combiner to stay secure if ML-KEM were broken.

Security Guarantee:
- Dual-PRK / KDF combiner: The resulting shared secret is computationally secure
  if EITHER the classical discrete-log problem on Curve25519 OR the Module Learning
  With Errors (M-LWE) lattice problem of ML-KEM remains computationally hard.
"""

from typing import Tuple, Dict
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from backend.crypto.primitives import (
    X25519Engine,
    MLKEM768Engine,
    HKDFEngine,
    CryptoError,
    compute_sha256_digest,
)


class HybridKEMEngine:
    ALGORITHM_NAME = "Hybrid-X25519-ML-KEM-768"
    HYBRID_SALT = b"QuantumShield-v1-HybridKEM-DomainSeparationSalt"
    INFO_PREFIX = b"QuantumShield-v1.1-Hybrid-X25519-MLKEM768-SharedSecret"
    
    CLASSICAL_PK_LEN = X25519Engine.PUBLIC_KEY_SIZE  # 32 bytes
    PQ_PK_LEN = MLKEM768Engine.PUBLIC_KEY_SIZE        # 1184 bytes
    HYBRID_PK_LEN = CLASSICAL_PK_LEN + PQ_PK_LEN       # 1216 bytes
    
    CLASSICAL_CT_LEN = 32                              # Ephemeral X25519 public key (32 bytes)
    PQ_CT_LEN = MLKEM768Engine.CIPHERTEXT_SIZE         # 1088 bytes
    HYBRID_CT_LEN = CLASSICAL_CT_LEN + PQ_CT_LEN       # 1120 bytes
    
    SHARED_SECRET_SIZE = 32                            # 256-bit hybrid secret

    @classmethod
    def _combine(cls, ss_classical: bytes, ss_pq: bytes, eph_x_pk: bytes,
                 recipient_x_pk: bytes, kem_ct: bytes) -> bytes:
        """KDF combiner binding both secrets, both ciphertexts and the recipient X25519 key."""
        return HKDFEngine.derive_key(
            secret_material=ss_pq + ss_classical,
            salt=cls.HYBRID_SALT,
            info=cls.INFO_PREFIX + eph_x_pk + recipient_x_pk + kem_ct,
            length=cls.SHARED_SECRET_SIZE,
        )

    @classmethod
    def generate_keypair(cls) -> Tuple[Dict[str, bytes], bytes]:
        """
        Generates dual (classical + post-quantum) key pairs.
        Returns:
            (private_keys_dict, hybrid_public_key_bytes)
            private_keys_dict = {
                "x25519_sk": bytes,
                "mlkem_sk_der": bytes
            }
            hybrid_public_key = x25519_pk (32 bytes) || mlkem_pk (1184 bytes)
        """
        x_sk, x_pk = X25519Engine.generate_keypair()
        kem_sk_der, kem_pk_raw = MLKEM768Engine.generate_keypair()
        
        hybrid_pk = x_pk + kem_pk_raw
        privates = {
            "x25519_sk": x_sk,
            "mlkem_sk_der": kem_sk_der,
        }
        return privates, hybrid_pk

    @classmethod
    def encapsulate(cls, hybrid_pk_bytes: bytes) -> Tuple[bytes, bytes]:
        """
        Encapsulate against recipient's composite public key.
        Returns:
            (hybrid_shared_secret_32b, hybrid_ciphertext_bytes)
            hybrid_ciphertext = ephemeral_x25519_pk (32 bytes) || mlkem_ciphertext (1088 bytes)
        """
        if len(hybrid_pk_bytes) != cls.HYBRID_PK_LEN:
            raise CryptoError(
                f"Invalid hybrid public key length: {len(hybrid_pk_bytes)}, expected {cls.HYBRID_PK_LEN}"
            )
        
        # Split recipient public keys
        recipient_x_pk = hybrid_pk_bytes[:cls.CLASSICAL_PK_LEN]
        recipient_kem_pk = hybrid_pk_bytes[cls.CLASSICAL_PK_LEN:]
        
        # 1. Ephemeral classical exchange
        eph_x_sk, eph_x_pk = X25519Engine.generate_keypair()
        ss_classical = X25519Engine.exchange(eph_x_sk, recipient_x_pk)
        
        # 2. Post-quantum encapsulation
        ss_pq, kem_ct = MLKEM768Engine.encapsulate(recipient_kem_pk)
        
        # 3. Hybrid Ciphertext assembly
        hybrid_ct = eph_x_pk + kem_ct
        
        # 4. KDF combiner (binds secrets, ciphertexts and recipient X25519 key)
        hybrid_shared_secret = cls._combine(ss_classical, ss_pq, eph_x_pk, recipient_x_pk, kem_ct)

        return hybrid_shared_secret, hybrid_ct

    @classmethod
    def decapsulate(cls, private_keys: Dict[str, bytes], hybrid_ct_bytes: bytes) -> bytes:
        """
        Decapsulates the hybrid ciphertext using recipient's classical and PQ private keys.
        Returns:
            hybrid_shared_secret_32b
        """
        if len(hybrid_ct_bytes) != cls.HYBRID_CT_LEN:
            raise CryptoError(
                f"Invalid hybrid ciphertext length: {len(hybrid_ct_bytes)}, expected {cls.HYBRID_CT_LEN}"
            )
        
        eph_x_pk = hybrid_ct_bytes[:cls.CLASSICAL_CT_LEN]
        kem_ct = hybrid_ct_bytes[cls.CLASSICAL_CT_LEN:]
        
        # 1. Classical shared secret recovery
        ss_classical = X25519Engine.exchange(private_keys["x25519_sk"], eph_x_pk)
        
        # 2. PQ shared secret decapsulation
        ss_pq = MLKEM768Engine.decapsulate(private_keys["mlkem_sk_der"], kem_ct)
        
        # 3. Identical combiner; recipient X25519 pk is recomputed from the private key
        recipient_x_pk = X25519PrivateKey.from_private_bytes(
            private_keys["x25519_sk"]
        ).public_key().public_bytes_raw()
        return cls._combine(ss_classical, ss_pq, eph_x_pk, recipient_x_pk, kem_ct)
