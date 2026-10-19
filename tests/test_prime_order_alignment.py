"""Deterministic edge cases for the manuscript's two prime-order groups."""

from dataclasses import replace

import pytest
from ecdsa.curves import SECP256k1
from ecdsa.ellipticcurve import INFINITY, Point, PointJacobi
from py_ecc.bls.point_compression import compress_G1, decompress_G1
from py_ecc.optimized_bls12_381 import (
    FQ, b, curve_order, field_modulus, is_inf, is_on_curve, multiply,
)

from gic.core import (
    PKRecon, SKGen, Setup, ViewU, iCertGen, iCertGen_CA, z_action_E,
)
from gic.ro import ro_default
from instantiations.bls import inst as bls
from instantiations.schnorr import inst as schnorr


@pytest.fixture(params=[schnorr, bls], ids=["p256", "bls12_381_g1"])
def instance(request):
    module = request.param
    factory = (module.make_schnorr_params if module is schnorr
               else module.make_bls_params)
    params, sampler = factory(lam=128)
    serializer = (module._point_to_bytes_compressed if module is schnorr
                  else module._g1_to_bytes_compressed)
    return module, params, sampler, serializer


def test_sampler_uses_full_zq(instance, monkeypatch):
    module, params, sampler, _ = instance
    bounds = []

    def sample_zero(bound):
        bounds.append(bound)
        return 0

    monkeypatch.setattr(module.secrets, "randbelow", sample_zero)
    assert sampler() == 0
    assert bounds == [params.H_ops.q]
    monkeypatch.setattr(module.secrets, "randbelow", lambda bound: bound - 1)
    assert sampler() == params.H_ops.q - 1


def test_zero_and_identity_group_operations(instance):
    _, params, _, _ = instance
    unit = params.E_ops.one()
    point = params.keygen(7)
    assert params.keygen(0) == unit
    assert params.keygen(params.H_ops.q) == unit
    assert params.E_ops.mul(point, unit) == point
    assert params.E_ops.mul(unit, point) == point
    assert params.E_ops.mul(point, params.E_ops.inv(point)) == unit
    assert params.E_ops.inv(unit) == unit
    assert z_action_E(params.E_ops, 0, point) == unit
    assert z_action_E(params.E_ops, -1, point) == params.E_ops.inv(point)
    assert z_action_E(params.E_ops, 19, unit) == unit


@pytest.mark.parametrize("secret", [0, 1, 17])
@pytest.mark.parametrize("identity", [b"", b"alice", b"\x00|id=\xffR="])
def test_canonical_point_and_certificate_roundtrip(instance, secret, identity):
    _, params, _, serialize = instance
    point = params.keygen(secret)
    encoded = serialize(point)
    assert params.ParsePublic(encoded) == point
    assert serialize(params.ParsePublic(encoded)) == encoded
    certificate = params.Encode(point, identity)
    assert certificate == b"R=" + encoded + b"|id=" + identity
    assert params.Decode(certificate) == (point, identity)
    assert params.Encode(*params.Decode(certificate)) == certificate


@pytest.mark.parametrize("secrets", [(0, 0, 0), (0, 5, -5), (-3, 1, 2),
                                    (3, 0, 7), (3, 7, 0), (11, 13, 17)])
def test_honest_correctness_zero_and_cancellation(instance, secrets):
    _, params, _, _ = instance
    # A fixed admissible challenge makes the zero reconstructed-secret case exact.
    params = replace(params, RO=lambda _certificate: 1)
    sk_c, k_u, k_c = (value % params.H_ops.q for value in secrets)
    coins = iter((sk_c, k_u, k_c))
    sample = lambda: next(coins)
    sk_c, pk_c = Setup(params, sample)
    (certificate, ca), (user_certificate, user) = iCertGen(
        params, b"alice", sk_c, sample,
    )
    assert certificate == user_certificate
    assert ca.k_C == k_c and user.k_U == k_u and ca.r == user.r
    expected_secret = (sk_c + k_u + k_c) % params.H_ops.q
    assert SKGen(params, user, certificate) == expected_secret
    assert PKRecon(params, certificate, pk_c) == params.keygen(expected_secret)
    if (k_u + k_c) % params.H_ops.q == 0:
        assert params.Decode(certificate)[0] == params.E_ops.one()


def test_hash_uses_identical_certificate_bytes_in_all_algorithms(instance):
    _, params, _, _ = instance
    hashed = []

    def oracle(certificate):
        hashed.append(certificate)
        return ro_default(certificate, lam=128)

    params = replace(params, RO=oracle)
    coins = iter((0, 31, 37))
    sample = lambda: next(coins)
    sk_c, pk_c = Setup(params, sample)
    (certificate, _), (_, user) = iCertGen(params, b"\x00|id=\xff", sk_c, sample)
    sk_u = SKGen(params, user, certificate)
    pk_u = PKRecon(params, certificate, pk_c)
    assert hashed == [certificate, certificate, certificate]
    assert params.keygen(sk_u) == pk_u
    assert 1 <= oracle(certificate) <= 2**128


@pytest.mark.parametrize("encoded", [False, True])
def test_ca_accepts_identity_without_preimage(instance, encoded):
    _, params, _, serialize = instance
    unit = params.E_ops.one()
    request = serialize(unit) if encoded else unit
    certificate, ca = iCertGen_CA(params, request, b"alice", 0, lambda: 0)
    assert params.Decode(certificate) == (unit, b"alice")
    assert ca.k_C == 0 and ca.r == 0


def _wrong_subgroup():
    # x=4 gives an on-curve point whose standard compressed form decompresses,
    # but whose order is not q. This reaches the subgroup check itself.
    y = pow(4**3 + 4, (field_modulus + 1) // 4, field_modulus)
    point = (FQ(4), FQ(y), FQ.one())
    encoded = int(compress_G1(point)).to_bytes(48, "big")
    assert is_on_curve(point, b)
    assert decompress_G1(int.from_bytes(encoded, "big")) == point
    assert not is_inf(multiply(point, curve_order))
    return point, encoded


def _invalid_public_inputs(module):
    values = [None, "not bytes", b"", b"garbage", b"\x00\x00", (), (1, 2),
              (1, 2, 3), object()]
    if module is schnorr:
        p = schnorr.P256Ops.p
        x = next(x for x in range(20) if pow(
            (x**3 + schnorr.P256Ops.a * x + schnorr.P256Ops.b) % p,
            (p - 1) // 2, p,
        ) == p - 1)
        values += [b"\x02" + p.to_bytes(32, "big"),
                   b"\x02" + x.to_bytes(32, "big"),
                   b"\x04" + bytes(32), SECP256k1.generator]
    else:
        wrong_point, wrong_bytes = _wrong_subgroup()
        values += [bytes(48), (7 << 381).to_bytes(48, "big"),
                   ((1 << 383) + field_modulus).to_bytes(48, "big"),
                   (FQ.one(), FQ.one(), FQ.one()), wrong_point, wrong_bytes]
    return values


def test_invalid_ca_input_rejected_before_randomness_hash_or_certificate(instance):
    module, params, _, _ = instance

    def forbidden(*_args):
        pytest.fail("rejected CA input reached randomness, Encode, or RO")

    guarded = replace(params, Encode=forbidden, RO=forbidden)
    for invalid in _invalid_public_inputs(module):
        assert iCertGen_CA(guarded, invalid, b"alice", 1, forbidden) is None
    assert iCertGen_CA(guarded, params.keygen(1), "alice", 1, forbidden) is None


def test_invalid_certificate_rejected_before_hash(instance):
    module, params, _, serialize = instance

    def forbidden(_certificate):
        pytest.fail("malformed certificate reached RO")

    guarded = replace(params, RO=forbidden)
    point = serialize(params.keygen(1))
    invalid_certificates = [b"", b"garbage", b"X=" + point + b"|id=alice",
                            b"R=" + point + b"id=alice", b"R=" + point,
                            "not bytes", bytearray(b"garbage")]
    invalid_certificates += [b"R=" + raw + b"|id=alice"
                             for raw in _invalid_public_inputs(module)
                             if isinstance(raw, bytes)]
    for certificate in invalid_certificates:
        assert PKRecon(guarded, certificate, params.keygen(1)) is None


def test_encode_rejects_nonmembers_and_nonbyte_identity(instance):
    module, params, _, _ = instance
    with pytest.raises(TypeError, match="identity must be bytes"):
        params.Encode(params.keygen(1), "alice")
    invalid_point = (SECP256k1.generator if module is schnorr else _wrong_subgroup()[0])
    with pytest.raises(ValueError):
        params.Encode(invalid_point, b"alice")


def test_p256_typed_input_normalizes_order_and_accepts_projective_identity():
    params, _ = schnorr.make_schnorr_params()
    generator = schnorr.P256Ops.gen
    point = Point(schnorr.P256Ops.curve, generator.x(), generator.y(), 2)
    assert params.ParsePublic(point).order() == schnorr.P256Ops.q
    projective_identity = PointJacobi(schnorr.P256Ops.curve, 0, 0, 0)
    assert params.ParsePublic(projective_identity) == INFINITY


def test_skgen_uses_only_view_and_hash(instance):
    _, params, _, _ = instance

    def forbidden(_certificate):
        pytest.fail("SKGen must not add certificate decoding")

    params = replace(params, Decode=forbidden, RO=lambda _certificate: 3)
    assert SKGen(params, ViewU(k_U=2, r=5), b"opaque certificate") == 11
