from credential import *
from petrelic.multiplicative.pairing import G1, G2, GT
import pytest

# Test with empty attribute list
def test_generate_key_empty_attributes():
    res = generate_key(list())
    assert res != None
    sk = res[0]
    pk = res[1]
    x = sk.x
    assert pk.g1 ** x == sk.X1
    assert pk.g2 ** x == pk.X2
    assert len(sk.yList) == 0
    assert len(pk.Y1List) == 0
    assert len(pk.Y2List) == 0

# Test with up to 10 attributes
def test_generate_key_fixed_attributes():
    for i in range(10):
        res = generate_key(list(range(i)))
        sk = res[0]
        pk = res[1]
        x = sk.x
        assert pk.g1 ** x == sk.X1
        assert pk.g2 ** x == pk.X2
        assert len(sk.yList) == i
        assert len(pk.Y1List) == i
        assert len(pk.Y2List) == i
        for j in range(i):
            assert pk.g1 ** sk.yList[j] == pk.Y1List[j] # Y1_j
            assert pk.g2 ** sk.yList[j] == pk.Y2List[j] # Y2_j

# Test signature empty list of attributes
def test_sign_empty():
    (sk, pk) = generate_key(list())
    sig = sign(sk, list())
    assert sig.sigma1 != G1.neutral_element
    assert sig.sigma1 ** sk.x == sig.sigma2
    assert verify(pk, sig, list())

# Test sign up to 10 attributes
def test_sign_verify_fixed_attr():
    for i in range(10):
        (sk, pk) = generate_key(list(range(i)))
        byte_list = list(map(lambda l: l.to_bytes(1, 'little'), range(i)))
        sig = sign(sk, byte_list)
        assert sig.sigma1 != G1.neutral_element
        s = sk.x
        for j in range(i):
            s += sk.yList[j] * Bn(int.from_bytes(byte_list[j], byteorder='little'))
        assert sig.sigma1 ** s == sig.sigma2
        # verify signatures
        assert verify(pk, sig, byte_list)

def test_verify_wrong_signature():
    (sk, pk) = generate_key(list(range(4)))
    byte_list = list(map(lambda l: l.to_bytes(1, 'little'), range(4)))
    wrong_byte_list = list(map(lambda l: l.to_bytes(1, 'little'), range(5)))
    sig = sign(sk, byte_list)

    # verify wrong signatures
    assert not verify(pk, sig, wrong_byte_list)

def test_create_issue_request_no_attributes():
    attributes: AttributeMap = {}
    (sk, pk) = generate_key(list())
    (ir, t) = create_issue_request(pk, attributes)
    assert ir.commitment == pk.g1 ** t

def test_create_issue_request_too_many_attributes():
    attributes: AttributeMap = [
        ValuedAttribute("a1", 0, bytes(1)),
        ValuedAttribute("a2", 1, bytes(2)),
        ValuedAttribute("a3", 2, bytes(3))
    ]
    (sk, pk) = generate_key(list(range(len(attributes) - 1)))
    with pytest.raises(Exception):
        create_issue_request(pk, attributes)

def test_create_issue_request_attributes_of_variable_length():
    attributes: AttributeMap = [
        ValuedAttribute("a1", 0, bytes()),
        ValuedAttribute("a2", 1, bytes(1234)),
        ValuedAttribute("a3", 2, bytes("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "utf-8")),
        ValuedAttribute("a4", 3, bytes('a', "utf-8"))
    ]
    (sk, pk) = generate_key(list(range(len(attributes))))
    (ir, _) = create_issue_request(pk, attributes)
    assert ir.num_user_attr == len(attributes)

def test_create_verify_zkp():
    client_attributes: AttributeMap = [
        ValuedAttribute("a1", 0, bytes(1)),
        ValuedAttribute("a2", 1, bytes(2)),
        ValuedAttribute("a3", 2, bytes(3))
    ]
    client_attributes = [attr.to_bn() for attr in client_attributes]
    (sk, pk) = generate_key(client_attributes)
    t = G1.order().random()
    C = pk.g1 ** t
    zkp = create_zk_proof_issuance(pk, C, client_attributes, t)
    assert verify_zk_proof_issuance(pk, C, zkp) == True
    fake_C = pk.g1 ** G1.order().random()
    assert verify_zk_proof_issuance(pk, fake_C, zkp) == False
    client_attributes.append(ValuedAttribute("a4", 3, bytes_to_bn(bytes(4))))
    with pytest.raises(Exception):
        create_zk_proof_issuance(pk, C, client_attributes_values, t)
    less_client_attributes = client_attributes[:2]
    less_attr_zkp = create_zk_proof_issuance(pk, C, less_client_attributes, t)
    assert verify_zk_proof_issuance(pk, C, less_attr_zkp) == True

def test_sign_issue_request_no_attributes():
    attributes: AttributeMap = []
    (sk, pk) = generate_key(list())
    (ir, _) = create_issue_request(pk, attributes)
    bs = sign_issue_request(sk, pk, ir, attributes)
    assert bs.sigma1 != None and bs.sigma2 != None

def test_sign_issue_request_too_many_attributes():
    client_attributes: AttributeMap = [
        ValuedAttribute("a1", 0, bytes(1)),
        ValuedAttribute("a2", 1, bytes(2)),
        ValuedAttribute("a3", 2, bytes(3))
    ]
    server_attributes: AttributeMap = [
        ValuedAttribute("a4", 3, bytes(4)),
        ValuedAttribute("a5", 4, bytes(5)),
        ValuedAttribute("a6", 5, bytes(6))
    ]
    (sk, pk) = generate_key(list(range(len(client_attributes) + len(server_attributes) - 1)))
    (ir, _) = create_issue_request(pk, client_attributes)
    with pytest.raises(Exception):
        sign_issue_request(sk, pk, ir, server_attributes)

def test_sign_issue_request_valid_attributes_number():
    client_attributes: AttributeMap = [
        ValuedAttribute("a1", 0, bytes(1)),
        ValuedAttribute("a2", 1, bytes(2)),
        ValuedAttribute("a3", 2, bytes(3))
    ]
    server_attributes: AttributeMap = [
        ValuedAttribute("a4", 3, bytes(4)),
        ValuedAttribute("a5", 4, bytes(5)),
        ValuedAttribute("a6", 5, bytes(6))
    ]
    (sk, pk) = generate_key(list(range(len(client_attributes) + len(server_attributes))))
    (ir, _) = create_issue_request(pk, client_attributes)
    sig = sign_issue_request(sk, pk, ir, server_attributes)
    assert sig.sigma1 != G1.neutral_element

def test_obtain_credential():
    client_attributes: AttributeMap = [
        ValuedAttribute("a1", 0, bytes(1)),
        ValuedAttribute("a2", 1, bytes(2)),
        ValuedAttribute("a3", 2, bytes(3))
    ]
    server_attributes: AttributeMap = [
        ValuedAttribute("a4", 3, bytes(4)),
        ValuedAttribute("a5", 4, bytes(5)),
        ValuedAttribute("a6", 5, bytes(6))
    ]
    (sk, pk) = generate_key(list(range(len(client_attributes) + len(server_attributes))))
    (ir, t) = create_issue_request(pk, client_attributes)
    sig = sign_issue_request(sk, pk, ir, server_attributes)
    cred = obtain_credential(pk, sig, client_attributes + server_attributes, t)
    assert cred.sigma1 == sig.sigma1
    assert cred.sigma2 == sig.sigma2 / (sig.sigma1 ** t)
    assert len(cred.attributes) == len(client_attributes) + len(server_attributes)