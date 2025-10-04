from credential import *
from stroll import *
from petrelic.multiplicative.pairing import G1, G2, GT
import pytest

def test_successful_registration():
    server = Server()
    all_subscriptions = ["a", "b", "c", "d", "e", "f"]
    username = "www"
    client_subscriptions = ["b", "f"]
    msg = bytes("message to sign", 'utf-8')
    (sk, pi) = server.generate_ca(all_subscriptions)
    client = Client()
    (issuance_req, cli_state) = client.prepare_registration(pi, username, client_subscriptions)
    server_response = server.process_registration(sk, pi, issuance_req, username, client_subscriptions)
    cred = client.process_registration_response(pi, server_response, cli_state)
    revealed_attributes = client_subscriptions[:1]
    sig = client.sign_request(pi, cred, msg, revealed_attributes)
    assert server.check_request_signature(pi, msg, revealed_attributes, sig)

def test_signature_for_subscription_not_in_all_subscriptions():
    server = Server()
    client = Client()
    
    all_subscriptions = ["a", "b", "c", "d", "e", "f"]
    username = "www"
    client_subscriptions = ["a", "b", "c", "d", "e", "f", "g"]
    msg = bytes("message to sign", 'utf-8')
    
    (sk, pi) = server.generate_ca(all_subscriptions)
    (issuance_req, cli_state) = client.prepare_registration(pi, username, client_subscriptions)
    server_response = server.process_registration(sk, pi, issuance_req, username, client_subscriptions)
    cred = client.process_registration_response(pi, server_response, cli_state)
    revealed_attributes = client_subscriptions
    sig = client.sign_request(pi, cred, msg, revealed_attributes)
    assert not server.check_request_signature(pi, msg, revealed_attributes, sig)

def test_modified_message():
    server = Server()
    client = Client()
    
    all_subscriptions = ["a", "b", "c", "d", "e", "f"]
    username = "www"
    client_subscriptions = ["a", "b", "c", "d", "e", "f"]
    msg = bytes("message to sign", 'utf-8')
    
    (sk, pi) = server.generate_ca(all_subscriptions)
    (issuance_req, cli_state) = client.prepare_registration(pi, username, client_subscriptions)
    server_response = server.process_registration(sk, pi, issuance_req, username, client_subscriptions)
    cred = client.process_registration_response(pi, server_response, cli_state)
    revealed_attributes = client_subscriptions + ["g"]
    sig = client.sign_request(pi, cred, msg, revealed_attributes)
    
    msg = bytes("modified message", 'utf-8')
    
    assert not server.check_request_signature(pi, msg, revealed_attributes, sig)

def test_signature_smuggling():
    server = Server()
    client = Client()
    
    all_subscriptions = ["a", "b", "c", "d", "e", "f"]
    username = "www"
    client_subscriptions = ["b", "f"]
    msg = bytes("message to sign", 'utf-8')
    
    (sk, pi) = server.generate_ca(all_subscriptions)
    (issuance_req, cli_state) = client.prepare_registration(pi, username, client_subscriptions)
    server_response = server.process_registration(sk, pi, issuance_req, username, client_subscriptions)
    cred = client.process_registration_response(pi, server_response, cli_state)
    revealed_attributes = client_subscriptions
    sig = client.sign_request(pi, cred, msg, revealed_attributes)

    signature: DisclosureProof = decode(sig)
    signature.disclosed_attrs.append(ValuedAttribute("g", 0, b'smuggling').to_bn())
    sig = encode(signature)

    assert not server.check_request_signature(pi, msg, revealed_attributes, sig)


