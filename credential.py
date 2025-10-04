"""
Skeleton credential module for implementing PS credentials

The goal of this skeleton is to help you implementing PS credentials. Following
this API is not mandatory and you can change it as you see fit. This skeleton
only provides major functionality that you will need.

You will likely have to define more functions and/or classes. In particular, to
maintain clean code, we recommend to use classes for things that you want to
send between parties. You can then use `jsonpickle` serialization to convert
these classes to byte arrays (as expected by the other classes) and back again.

We also avoided the use of classes in this template so that the code more closely
resembles the original scheme definition. However, you are free to restructure
the functions provided to resemble a more object-oriented interface.
"""

from typing import Any, List, Tuple

from serialization import jsonpickle

import hashlib

from petrelic.multiplicative.pairing import G1, G2, GT, G1Element
from petrelic.bn import Bn
from secrets import randbelow

# Type hint aliases
# Feel free to change them as you see fit.
# Maybe at the end, you will not need aliases at all!

# A secret key: (x, X1, [y_1, ..., y_L])
class SecretKey:
    def __init__(self, x, X1, yList):
        self.x = x
        self.X1 = X1
        self.yList = yList

# A public key: (g1, Y1_1, ..., Y1_L, g2, X2, Y2_1, ..., Y2_L)
class PublicKey:
    def __init__(self, g1, Y1List, g2, X2, Y2List):
        self.g1 = g1
        self.Y1List = Y1List
        self.X2 = X2
        self.g2 = g2
        self.Y2List = Y2List

class Signature:
    def __init__(self, sigma1, sigma2):
        self.sigma1 = sigma1
        self.sigma2 = sigma2

class ZK_Proof:
    def __init__(self, c, s_t, s_map):
        self.c = c
        self. s_t = s_t
        self.s_map = s_map

class Attribute:
    def __init__(self, name: str, index: int):
        self.name = name
        self.index = index

class ValuedAttribute(Attribute):
    def __init__(self, name: str, index: int, value: bytes):
        super().__init__(name, index)
        self.value = value

    def to_bn(self):
        return ValuedBnAttribute(self.name, self.index, bytes_to_bn(self.value))
    
    def __eq__(self, other):
        return self.name == other.name and self.index == other.index and self.value == other.value
        

class ValuedBnAttribute(Attribute):
    def __init__(self, name: str, index: int, value: Bn):
        super().__init__(name, index)
        self.value = value

AttributeMap = list[ValuedAttribute]
AttributeBnMap = list[ValuedBnAttribute]

class IssueRequest:
    def __init__(self, commitment, num_user_attr, zk_proof):
        self.commitment = commitment
        self.num_user_attr = num_user_attr
        self.zk_proof = zk_proof

BlindSignature = Signature

class AnonymousCredential(Signature):
    def __init__(self, sigma1, sigma2, attributes: AttributeMap):
        super().__init__(sigma1, sigma2)
        self.attributes = attributes

class DisclosureProof():
    def __init__(self, rand_sig, disclosed_attrs, zk_proof):
        self.rand_sig: Signature = rand_sig
        self.disclosed_attrs: AttributeMap = disclosed_attrs
        self.zk_proof: ZK_Proof = zk_proof

def bytes_to_bn(Bytes: bytes) -> Bn:
    return Bn(int.from_bytes(Bytes, byteorder='little'))

######################
## SIGNATURE SCHEME ##
######################


def generate_key(
        attributes: List[Attribute]
    ) -> Tuple[SecretKey, PublicKey]:
    """ Generate signer key pair (see ABC guide) """

    order = G1.order()
    g1 = G1.generator() ** order.random()
    g2 = G2.generator() ** order.random()
    x = order.random()
    X1 = g1 ** x
    X2 = g2 ** x
    yList = list()
    Y1List = list()
    Y2List = list()
    for attr in attributes:
        y = order.random()
        yList.append(y)
        Y1List.append(g1 ** y)
        Y2List.append(g2 ** y)
    pk = PublicKey(g1, Y1List, g2, X2, Y2List)
    sk = SecretKey(x, X1, yList)
    return (sk, pk)


def sign(
        sk: SecretKey,
        msgs: List[bytes]
    ) -> Signature:
    """ Sign the vector of messages `msgs` """
    # find the random generator h of G1 
    h = G1.neutral_element()
    order= G1.order()
    while(h == G1.neutral_element() or h == 0):
        h = G1.generator() ** order.random()
    
    # calculate exponent
    L = len(msgs)
    exponent = sk.x
    for i in range(L):
        exponent += sk.yList[i] * bytes_to_bn(msgs[i])

    # return signature
    return Signature(h, h ** exponent)


def verify(
        pk: PublicKey,
        signature: Signature,
        msgs: List[bytes]
    ) -> bool:
    """ Verify the signature on a vector of messages """

    # check σ1 is not neutral element of G1
    if (signature.sigma1 == G1.neutral_element()):
        return False
    
    # check if the message has the same length as the public key
    if len(pk.Y2List) != len(msgs) or len(pk.Y1List) != len(msgs):
        return False

    
    # calculate Xtilde * mul(Yi tildes ** mi)
    L = len(msgs)
    result_mult = pk.X2
    for i in range(L):
        result_mult *= pk.Y2List[i] ** Bn(int.from_bytes(msgs[i], byteorder='little'))

    # Lefthand side of the check
    A_lh = signature.sigma1
    B_lh = result_mult
    # Righthand side of the check
    A_rh = signature.sigma2
    B_rh = pk.g2
    
    # check signature
    return A_lh.pair(B_lh) == A_rh.pair(B_rh)


#################################
## ATTRIBUTE-BASED CREDENTIALS ##
#################################


def hash_inputs(group_elem_list: List[G1Element]) -> Bn:
    """
    Hash a list of elements in G1
    elements of group_elem_list must be in G1
    """
    int_list = map(lambda e: e.to_binary(), group_elem_list)
    hash = hashlib.new('sha256')
    for i in int_list:
        hash.update(i)
    return Bn.from_binary(hash.digest()) % G1.order()

def create_zk_proof_issuance(
    pk: PublicKey,
    C,
    user_attributes: AttributeBnMap,
    t: Bn,
    m: bytes = b''
    ) -> ZK_Proof:
    """
    Create a non interactive ZK proof
    """

    nb_user_attributes = len(user_attributes)
    if(len(pk.Y1List) < nb_user_attributes):
        raise Exception("Too many user attributes")
    rt = G1.order().random()
    R = pk.g1 ** rt
    rai_list: {int: Bn} = {}
    for attr in user_attributes:
        rai = G1.order().random()
        rai_list.update({attr.index: rai})
        R *= pk.Y1List[attr.index] ** rai
    c = hash_inputs([pk.g1] + pk.Y1List + [C, R, G1.generator() ** Bn.from_binary(m)])
    st = (rt + c * t) % G1.order()
    s_map: {int: Bn} = {}
    for attr in user_attributes:
        s_map.update({attr.index: (rai_list.get(attr.index) + c * attr.value) % G1.order()})
    return ZK_Proof(c, st, s_map)

def verify_zk_proof_issuance(
        pk: PublicKey,
        C,
        zkp: ZK_Proof,
        m: bytes = b''
    ) -> bool:
    """ Verify a ZK_Proof
    Non interactive Fiat-Shamir Pedersen commitment
    """
    R = pk.g1 ** zkp.s_t * C ** (-zkp.c)
    
    if len(zkp.s_map) > len(pk.Y1List):
        return false

    for i, val in zkp.s_map.items():
        R = R * pk.Y1List[i] ** val

    c = hash_inputs([pk.g1] + pk.Y1List + [C, R, G1.generator() ** Bn.from_binary(m)])

    return c == zkp.c


## ISSUANCE PROTOCOL ##

def create_issue_request(
        pk: PublicKey,
        user_attributes: AttributeMap
    ) -> (IssueRequest, Bn):
    """ Create an issuance request

    This corresponds to the "user commitment" step in the issuance protocol.

    *Warning:* You may need to pass state to the `obtain_credential` function.
    """
    t = G1.order().random()
    C = pk.g1 ** t

    nb_user_attributes = len(user_attributes)
    if nb_user_attributes > len(pk.Y1List):
        raise Exception("user attributes list longer than public key list")

    user_attributes = [attr.to_bn() for attr in user_attributes]
    for attr in user_attributes:
        C = C * pk.Y1List[attr.index] ** attr.value

    zk_proof = create_zk_proof_issuance(pk, C, user_attributes, t)
    return IssueRequest(C, nb_user_attributes, zk_proof), t


def sign_issue_request(
        sk: SecretKey,
        pk: PublicKey,
        request: IssueRequest,
        issuer_attributes: AttributeMap
    ) -> BlindSignature:
    """ Create a signature corresponding to the user's request

    This corresponds to the "Issuer signing" step in the issuance protocol.
    """
    
    if len(issuer_attributes) + request.num_user_attr != len(pk.Y1List):
        raise Exception("total num of attributes not equivalent to key length")
    
    if not verify_zk_proof_issuance(pk, request.commitment, request.zk_proof):
        raise Exception("Validating ZK Proof of user_attribute claim failed!")

    mul = sk.X1 * request.commitment
    for attr in issuer_attributes:
        mul = mul * pk.Y1List[attr.index] ** bytes_to_bn(attr.value)

    u = G1.order().random()
    sigma2 = mul ** u
    sigma1 = pk.g1 ** u

    return BlindSignature(sigma1, sigma2)

def obtain_credential(
        pk: PublicKey,
        response: BlindSignature,
        attributes: AttributeMap,
        t
    ) -> AnonymousCredential:
    """ Derive a credential from the issuer's response

    This corresponds to the "Unblinding signature" step.
    """
    return AnonymousCredential(response.sigma1, response.sigma2 / response.sigma1 ** t, attributes)


## Helper functions for the showing protocol ##

def calculate_C(
    pk: PublicKey,
    randomized_signature: Signature,
    disclosed_attrs: AttributeBnMap
):
    # calculate the numerator
    numerator = randomized_signature.sigma2.pair(pk.g2)
    for attr in disclosed_attrs:
        numerator *= randomized_signature.sigma1.pair(pk.Y2List[attr.index]) ** -attr.value
    
    # calculate the denominator
    denominator = randomized_signature.sigma1.pair(pk.X2)

    return numerator / denominator



def create_zk_proof_showing(
    pk: PublicKey,
    C,
    hidden_attrs: AttributeBnMap,
    randomized_signature: Signature,
    t: Bn,
    m: bytes = b''
    ) -> ZK_Proof:
    """
    Create a non interactive ZK proof
    """

    if(len(pk.Y1List) < len(hidden_attrs)):
        raise Exception("Too many hidden attributes")
    
    gt = randomized_signature.sigma1.pair(pk.g2)
    
    rt = GT.order().random()
    R = gt ** rt
    rai_list: {int: Bn} = {}
    for attr in hidden_attrs:
        rai = GT.order().random()
        rai_list.update({attr.index: rai})
        R *= randomized_signature.sigma1.pair(pk.Y2List[attr.index]) ** rai

    # we decided to include the public key Y2 list in the hash as public information
    c = hash_inputs([gt] + pk.Y2List + [C, R, gt ** Bn.from_binary(m)])
    st = (rt + c * t) % GT.order()
    s_map: {int: Bn} = {}
    for attr in hidden_attrs:
        s_map.update({int(attr.index): (rai_list.get(attr.index) + c * attr.to_bn().value) % GT.order()})
    return ZK_Proof(c, st, s_map)

def verify_zk_proof_showing(
        pk: PublicKey,
        C,
        disclosure_proof: DisclosureProof,
        m: bytes = b''
    ) -> bool:
    """ Verify a ZK_Proof
    Non interactive Fiat-Shamir Pedersen commitment
    """
    if disclosure_proof.rand_sig.sigma1 == 1: return False
    
    randomized_signature = disclosure_proof.rand_sig
    zkp = disclosure_proof.zk_proof

    gt = randomized_signature.sigma1.pair(pk.g2)
    R = (gt ** zkp.s_t) * (C ** (- zkp.c))
    
    if len(zkp.s_map) > len(pk.Y2List):
        return false
    
    for i, val in zkp.s_map.items():
        R *= randomized_signature.sigma1.pair(pk.Y2List[int(i)]) ** val

    c = hash_inputs([gt] + pk.Y2List + [C, R, gt ** Bn.from_binary(m)])

    return c == zkp.c




## SHOWING PROTOCOL ##

def create_disclosure_proof(
        pk: PublicKey,
        credential: AnonymousCredential,
        hidden_attributes: AttributeMap,
        message: bytes
    ) -> DisclosureProof:
    """ Create a disclosure proof """
    
    t = G1.order().random()
    r = G1.order().random()

    rand_sig = Signature(credential.sigma1 ** r, (credential.sigma2 * credential.sigma1 ** t) ** r)
    
    disclosed_attributes: AttributeMap = [ attr for attr in credential.attributes if attr not in hidden_attributes]


    disclosed_attributes = [attr.to_bn() for attr in disclosed_attributes]

    C = calculate_C(pk, rand_sig, disclosed_attributes)

    zk_proof = create_zk_proof_showing(pk, C, hidden_attributes, rand_sig, t, message)

    return DisclosureProof(
        rand_sig,
        disclosed_attributes, 
        zk_proof
    )

def verify_disclosure_proof(
        pk: PublicKey,
        disclosure_proof: DisclosureProof,
        message: bytes
    ) -> bool:
    """ Verify the disclosure proof

    Hint: The verifier may also want to retrieve the disclosed attributes
    """
    C = calculate_C(pk, disclosure_proof.rand_sig, disclosure_proof.disclosed_attrs)

    return verify_zk_proof_showing(pk, C, disclosure_proof, message)

