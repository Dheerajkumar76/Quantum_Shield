"""
QuantumShield Pydantic Data Models
==================================
Defines schemas for User Registration, Public Key Distribution,
Encrypted Transfer Packages, Encrypted Messages, and Benchmarks.
"""

from typing import Dict, Any, List, Optional
from pydantic import BaseModel, Field


class UserRegisterRequest(BaseModel):
    user_id: str = Field(..., description="Unique username / identity handle")
    display_name: str = Field(..., description="User's full name or label")
    profile: str = Field("post-quantum", description="Cryptographic profile (classical, post-quantum, hybrid)")
    public_keys: Dict[str, Any] = Field(..., description="Public keys and fingerprints")
    private_vault: Optional[Dict[str, Any]] = Field(None, description="Private vault; stored only after password sealing")


class UserProfileResponse(BaseModel):
    user_id: str
    display_name: str
    profile: str
    public_keys: Dict[str, Any]
    created_at: float


class TransferPackageSubmit(BaseModel):
    package_id: str
    sender_id: str
    recipient_id: str
    profile: str
    package_data: Dict[str, Any]


class EncryptedMessageSubmit(BaseModel):
    message_id: str
    sender_id: str
    recipient_id: str
    profile: str
    timestamp: float
    encrypted_payload: Dict[str, Any]


class BenchmarkRequest(BaseModel):
    profiles: List[str] = Field(default=["classical", "post-quantum", "hybrid"])
    file_sizes_kb: List[int] = Field(default=[1024, 10240])  # 1 MB, 10 MB (100 MB = 102400 is opt-in)
    iterations: int = Field(default=10, ge=1, le=100, description="Measured repetitions per file workload")
    primitive_iterations: int = Field(default=300, ge=10, le=5000, description="Measured repetitions per primitive")
    warmup: int = Field(default=20, ge=0, le=500, description="Untimed warm-up repetitions per primitive")
    include_algorithms: bool = Field(default=True, description="Also run the per-algorithm comparison sweep")
    algorithm_iterations: int = Field(default=200, ge=5, le=2000, description="Max repetitions per algorithm operation")


class SecurityTestRunRequest(BaseModel):
    test_ids: Optional[List[str]] = Field(default=None, description="Specific security tests to run or all if None")


class PublicKeyRegistration(BaseModel):
    """Client-managed identity: public keys plus a proof-of-possession signature."""
    user_id: str
    display_name: str
    profile: str
    kem_pk_hex: str
    sig_pk_hex: str
    proof_signature_hex: str
