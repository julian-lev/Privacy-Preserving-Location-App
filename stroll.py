"""
Classes that you need to complete.
"""

from typing import Any, Dict, List, Union, Tuple

from serialization import jsonpickle

from credential import *
from petrelic.bn import Bn

# Type aliases
State = Tuple[Bn, AttributeMap] # client defined random number and client defined attributes

# encode any object to bytes
def encode(obj: Any) -> bytes:
    return jsonpickle.encode(obj).encode('utf-8')

# decode any object from bytes
def decode(obj: bytes) -> Any:
    return jsonpickle.decode(obj.decode('utf-8'))

USERNAME = "username" # the username attribute
USER_PK = "user_private_key" # the user's private key attribute

class Server:
    """Server"""


    def __init__(self):
        """
        Server constructor.
        """


    @staticmethod
    def generate_ca(
            subscriptions: List[str]
        ) -> Tuple[bytes, bytes]:
        """Initializes the credential system. Runs exactly once in the
        beginning. Decides on schemes public parameters and choses a secret key
        for the server.

        Args:
            subscriptions: a list of all valid attributes. Users cannot get a
                credential with a attribute which is not included here.

        Returns:
            tuple containing:
                - server's secret key
                - server's public information
            You are free to design this as you see fit, but the return types
            should be encoded as bytes.
        """
        ordering = [USERNAME, USER_PK] + subscriptions
        (sk, pk) = generate_key(list(range(len(ordering))))
        sk_bytes = encode(sk)
        public_info_bytes = encode((pk, ordering))
        return (sk_bytes, public_info_bytes)

    def process_registration(
            self,
            server_sk: bytes,
            server_pk: bytes,
            issuance_request: bytes,
            username: str,
            subscriptions: List[str]
        ) -> bytes:
        """ Registers a new account on the server.

        Args:
            server_sk: the server's secret key (serialized)
            issuance_request: The issuance request (serialized)
            username: username
            subscriptions: attributes


        Return:
            serialized response (the client should be able to build a
                credential with this response).
        """
        sk: SecretKey = decode(server_sk)
        (pk, ordering) = decode(server_pk)
        attributes_map = [ValuedAttribute(USERNAME, ordering.index(USERNAME), encode(username))]
        for i in range(2, len(ordering)):
            attr = ValuedAttribute(ordering[i], i, encode(ordering[i] in subscriptions))
            attributes_map.append(attr)
        request: IssueRequest = decode(issuance_request)
        new_s_map = {int(k): v for k, v in request.zk_proof.s_map.items()}
        request.zk_proof.s_map = new_s_map
        blind_signature = sign_issue_request(sk, pk, request, attributes_map)
        return encode((blind_signature, attributes_map))


    def check_request_signature(
        self,
        server_pk: bytes,
        message: bytes,
        revealed_attributes: List[str],
        signature: bytes
        ) -> bool:
        """ Verify the signature on the location request

        Args:
            server_pk: the server's public key (serialized)
            message: The message to sign
            revealed_attributes: revealed attributes
            signature: user's authorization (serialized)

        Returns:
            whether a signature is valid
        """
        (pk, ordering) = decode(server_pk)
        client_proof: DisclosureProof = decode(signature)
        if [attr.name for attr in client_proof.disclosed_attrs] != revealed_attributes:
            return False
        is_valid = verify_disclosure_proof(pk, client_proof, message)
        return is_valid


class Client:
    """Client"""

    def __init__(self):
        """
        Client constructor.
        """
        (self.sk, self.pk) = generate_key(list(range(1))) # assuming only 1 object will be signed


    def prepare_registration(
            self,
            server_pk: bytes,
            username: str,
            subscriptions: List[str]
        ) -> Tuple[bytes, State]:
        """Prepare a request to register a new account on the server.

        Args:
            server_pk: a server's public key (serialized)
            username: user's name
            subscriptions: user's subscriptions

        Return:
            A tuple containing:
                - an issuance request
                - A private state. You can use state to store and transfer information
                from prepare_registration to proceed_registration_response.
                You need to design the state yourself.
        """
        (pk, ordering) = decode(server_pk)
        attribute_map: AttributeMap = [ValuedAttribute(USER_PK, ordering.index(USER_PK), encode(PublicKey))]
        (issuance_req, private_number) = create_issue_request(pk, attribute_map)
        return (encode(issuance_req), (private_number, attribute_map))


    def process_registration_response(
            self,
            server_pk: bytes,
            server_response: bytes,
            private_state: State
        ) -> bytes:
        """Process the response from the server.

        Args:
            server_pk a server's public key (serialized)
            server_response: the response from the server (serialized)
            private_state: state from the prepare_registration
            request corresponding to this response

        Return:
            credentials: create an attribute-based credential for the user
        """
        (private_number, client_attr_map) = private_state
        (pk, ordering) = decode(server_pk)
        (blind_signature, server_attr_map) = decode(server_response)
        anonymous_credential = obtain_credential(
            pk,
            blind_signature,
            client_attr_map + server_attr_map,
            private_number
        )
        return encode(anonymous_credential)

    def sign_request(
            self,
            server_pk: bytes,
            credentials: bytes,
            message: bytes,
            types: List[str]
        ) -> bytes:
        """Signs the request with the client's credential.

        Arg:
            server_pk: a server's public key (serialized)
            credential: client's credential (serialized)
            message: message to sign
            types: which attributes should be sent along with the request?

        Returns:
            A message's signature (serialized)
        """
        (pk, ordering) = decode(server_pk)
        anonymous_credential: AnonymousCredential = decode(credentials)
        anonymous_credential.attributes
        disclosure_proof = create_disclosure_proof(
            pk,
            anonymous_credential,
            [attr for attr in anonymous_credential.attributes if attr.name not in types],
            message
        )
        return encode(disclosure_proof)
