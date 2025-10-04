from credential import *
from stroll import *
from petrelic.multiplicative.pairing import G1, G2, GT
import pytest
import time
import numpy as np
import matplotlib.pyplot as plt
from sys import getsizeof

def test_computation_key_generation():

    max_subscriptions = list(range(0, 100, 5))
    nb_runs = 10
    averages = max_subscriptions.copy()
    std_devs = max_subscriptions.copy()

    for index in range(len(max_subscriptions)):
        nb_sub = max_subscriptions[index]
        times = list(range(nb_runs))
        for i in range(nb_runs):
            all_subscriptions = list(range(nb_sub))
            t0 = time.time_ns()
            server = Server()
            (sk, pi) = server.generate_ca(all_subscriptions)
            client = Client()
            t1 = time.time_ns()
            times[i] = t1 - t0
        avg = sum(times) / nb_runs
        std_dev = np.std(times)
        averages[index] = avg
        std_devs[index] = std_dev

    # Plotting with error bars
    labels = ['Number of subscriptions', 'Time (nanoseconds)', 'Effect of the number of subscriptions on the computation time']
    plot_time("comp_keygen.pdf", labels, max_subscriptions, averages, std_devs)

def test_computation_issuance():
    max_nb_subscriptions = 100
    nb_user_subscriptions = list(range(0, max_nb_subscriptions, 5))
    nb_runs = 20
    averages = nb_user_subscriptions.copy()
    std_devs = nb_user_subscriptions.copy()
    username = "www"

    for index in range(len(nb_user_subscriptions)):
        client_subscriptions = list(range(nb_user_subscriptions[index]))
        times = list(range(nb_runs))
        for i in range(nb_runs):
            all_subscriptions = list(range(max_nb_subscriptions))
            server = Server()
            (sk, pi) = server.generate_ca(all_subscriptions)
            client = Client()
            t0 = time.time_ns()
            (issuance_req, cli_state) = client.prepare_registration(pi, username, client_subscriptions)
            server_response = server.process_registration(sk, pi, issuance_req, username, client_subscriptions)
            cred = client.process_registration_response(pi, server_response, cli_state)
            t1 = time.time_ns()
            times[i] = t1 - t0
        avg = sum(times) / nb_runs
        std_dev = np.std(times)
        averages[index] = avg
        std_devs[index] = std_dev

    # Plotting with error bars
    labels = ['Number of user subscriptions', 'Time (nanoseconds)', 'Effect of the number of user subscriptions on the computation time']
    plot_time("comp_issuance.pdf", labels, nb_user_subscriptions, averages, std_devs)

def test_computation_showing():
    # benchmark with a variable number of revealed attrributes
    max_nb_subscriptions = 100
    nb_user_subscriptions = 50
    user_subscriptions = list(range(nb_user_subscriptions))
    nb_runs = 10
    nb_revealed_attr = range(nb_user_subscriptions)
    averages = list(range(len(nb_revealed_attr)))
    std_devs = averages.copy()
    username = "www"
    msg = b"aaaaaa"

    for index in range(len(nb_revealed_attr)):
        revealed_attr_nb = nb_revealed_attr[index]
        times = list(range(nb_runs))
        for i in range(nb_runs):
            all_subscriptions = list(range(max_nb_subscriptions))
            server = Server()
            (sk, pi) = server.generate_ca(all_subscriptions)
            client = Client()
            (issuance_req, cli_state) = client.prepare_registration(pi, username, user_subscriptions)
            server_response = server.process_registration(sk, pi, issuance_req, username, user_subscriptions)
            cred = client.process_registration_response(pi, server_response, cli_state)
            revealed_attributes = user_subscriptions[:revealed_attr_nb]
            t0 = time.time_ns()
            sig = client.sign_request(pi, cred, msg, revealed_attributes)
            t1 = time.time_ns()
            times[i] = t1 - t0
        avg = sum(times) / nb_runs
        std_dev = np.std(times)
        averages[index] = avg
        std_devs[index] = std_dev

    # Plotting with error bars
    labels = ['Number of revealed attributes', 'Time (nanoseconds)', 'Effect of the number of revealed attributes on the computation time']
    plot_time("comp_showing.pdf", labels, nb_revealed_attr, averages, std_devs)

def test_computation_verifying():
    # benchmark with a variable number of revealed attrributes
    max_nb_subscriptions = 100
    nb_user_subscriptions = 50
    user_subscriptions = list(range(nb_user_subscriptions))
    nb_runs = 10
    nb_revealed_attr = range(nb_user_subscriptions)
    averages = list(range(len(nb_revealed_attr)))
    std_devs = averages.copy()
    username = "www"
    msg = b"aaaaaa"

    for index in range(len(nb_revealed_attr)):
        revealed_attr_nb = nb_revealed_attr[index]
        times = list(range(nb_runs))
        for i in range(nb_runs):
            all_subscriptions = list(range(max_nb_subscriptions))
            server = Server()
            (sk, pi) = server.generate_ca(all_subscriptions)
            client = Client()
            (issuance_req, cli_state) = client.prepare_registration(pi, username, user_subscriptions)
            server_response = server.process_registration(sk, pi, issuance_req, username, user_subscriptions)
            cred = client.process_registration_response(pi, server_response, cli_state)
            revealed_attributes = user_subscriptions[:revealed_attr_nb]
            sig = client.sign_request(pi, cred, msg, revealed_attributes)
            t0 = time.time_ns()
            res = server.check_request_signature(pi, msg, revealed_attributes, sig)
            t1 = time.time_ns()
            times[i] = t1 - t0
        avg = sum(times) / nb_runs
        std_dev = np.std(times)
        averages[index] = avg
        std_devs[index] = std_dev

    # Plotting with error bars
    labels = ['Number of revealed attributes', 'Time (nanoseconds)', 'Effect of the number of revealed attributes on the computation time']
    plot_time("comp_verifying.pdf", labels, nb_revealed_attr, averages, std_devs)


def plot_time(filename, labels, nb_scalars, data, std_dev, dot_label = 'Average Time'):
    # Plotting with error bars
    plt.clf()
    plt.errorbar( nb_scalars, data, yerr = std_dev, fmt='ro', capsize=5, label=dot_label)

    plt.xlabel(labels[0])
    plt.ylabel(labels[1])
    plt.title(labels[2])
    plt.legend()
    plt.grid()
    plt.savefig(filename)

def test_communication_key_generation():
    max_clients = list(range(0, 100, 5))
    nb_runs = 10
    averages = max_clients.copy()
    std_devs = max_clients.copy()

    for index in range(len(max_clients)):
        nb_cli = max_clients[index]
        nb_bytes = list(range(nb_runs))
        for i in range(nb_runs):
            all_subscriptions = ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"]
            server = Server()
            (sk, pi) = server.generate_ca(all_subscriptions)
            for cli in range(nb_cli):
                client = Client()
                nb_bytes[i] += 0 # no data exchanged between the clients and the server
            nb_bytes[i] = nb_bytes[i] / 1000 #kB
        avg = sum(nb_bytes) / nb_runs
        std_dev = np.std(nb_bytes)
        averages[index] = avg
        std_devs[index] = std_dev

    # Plotting with error bars
    labels = ['Number of clients', 'Kilobytes transmitted', 'Effect of the number of clients on the communication cost']
    plot_time("comm_keygen.pdf", labels, max_clients, averages, std_devs, dot_label='Average KB')

def test_communication_issuance():
    max_clients = list(range(0, 100, 5))
    nb_runs = 10
    averages = max_clients.copy()
    std_devs = max_clients.copy()
    username = "www"

    for index in range(len(max_clients)):
        nb_cli = max_clients[index]
        nb_bytes = list(range(nb_runs))
        for i in range(nb_runs):
            all_subscriptions = ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"]
            server = Server()
            (sk, pi) = server.generate_ca(all_subscriptions)
            for cli in range(nb_cli):
                client_subscriptions = all_subscriptions[:randbelow(len(all_subscriptions))]
                client = Client()
                nb_bytes[i] += getsizeof(pi) #server transfer pi to the client
                (issuance_req, cli_state) = client.prepare_registration(pi, username, client_subscriptions)
                nb_bytes[i] += getsizeof(issuance_req) + getsizeof(username) + getsizeof(client_subscriptions) # client transfer issuance _req, username and client_subscriptions to the server
                server_response = server.process_registration(sk, pi, issuance_req, username, client_subscriptions)
                nb_bytes[i] += getsizeof(server_response) # server transfer server_response to the client
                cred = client.process_registration_response(pi, server_response, cli_state)
            nb_bytes[i] = nb_bytes[i] / 1000 #kB
        avg = sum(nb_bytes) / nb_runs
        std_dev = np.std(nb_bytes)
        averages[index] = avg
        std_devs[index] = std_dev

    # Plotting with error bars
    labels = ['Number of clients', 'Kilobytes transmitted', 'Effect of the number of clients on the communication cost']
    plot_time("comm_issuance.pdf", labels, max_clients, averages, std_devs, dot_label='Average KB')

def test_communication_showing():
    max_clients = list(range(0, 100, 5))
    nb_runs = 10
    averages = max_clients.copy()
    std_devs = max_clients.copy()
    username = "www"
    msg = b"aaaaaa"

    for index in range(len(max_clients)):
        nb_cli = max_clients[index]
        nb_bytes = list(range(nb_runs))
        for i in range(nb_runs):
            all_subscriptions = ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"]
            revealed_attributes = all_subscriptions[:1]
            server = Server()
            (sk, pi) = server.generate_ca(all_subscriptions)
            for cli in range(nb_cli):
                client_subscriptions = all_subscriptions[:randbelow(len(all_subscriptions))]
                client = Client()
                (issuance_req, cli_state) = client.prepare_registration(pi, username, client_subscriptions)
                server_response = server.process_registration(sk, pi, issuance_req, username, client_subscriptions)
                cred = client.process_registration_response(pi, server_response, cli_state)
                sig = client.sign_request(pi, cred, msg, revealed_attributes)
                nb_bytes[i] += getsizeof(sig) # client transfer sig to the server
            nb_bytes[i] = nb_bytes[i] / 1000 #kB
        avg = sum(nb_bytes) / nb_runs
        std_dev = np.std(nb_bytes)
        averages[index] = avg
        std_devs[index] = std_dev

    # Plotting with error bars
    labels = ['Number of clients', 'Kilobytes transmitted', 'Effect of the number of clients on the communication cost']
    plot_time("comm_showing.pdf", labels, max_clients, averages, std_devs, dot_label='Average KB')

def test_communication_verifying():
    max_clients = list(range(0, 100, 5))
    nb_runs = 10
    averages = max_clients.copy()
    std_devs = max_clients.copy()
    username = "www"
    msg = b"aaaaaa"

    for index in range(len(max_clients)):
        nb_cli = max_clients[index]
        nb_bytes = list(range(nb_runs))
        for i in range(nb_runs):
            all_subscriptions = ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"]
            server = Server()
            (sk, pi) = server.generate_ca(all_subscriptions)
            for cli in range(nb_cli):
                client_subscriptions = all_subscriptions[:randbelow(len(all_subscriptions))]
                revealed_attributes = client_subscriptions[:1]
                client = Client()
                (issuance_req, cli_state) = client.prepare_registration(pi, username, client_subscriptions)
                server_response = server.process_registration(sk, pi, issuance_req, username, client_subscriptions)
                cred = client.process_registration_response(pi, server_response, cli_state)
                sig = client.sign_request(pi, cred, msg, revealed_attributes)
                res = server.check_request_signature(pi, msg, revealed_attributes, sig)
                nb_bytes[i] += getsizeof(sig) # server transfer res to client
            nb_bytes[i] = nb_bytes[i] / 1000 #kB
        avg = sum(nb_bytes) / nb_runs
        std_dev = np.std(nb_bytes)
        averages[index] = avg
        std_devs[index] = std_dev

    # Plotting with error bars
    labels = ['Number of clients', 'Kilobytes transmitted', 'Effect of the number of clients on the communication cost']
    plot_time("comm_verifying.pdf", labels, max_clients, averages, std_devs, dot_label='Average KB')