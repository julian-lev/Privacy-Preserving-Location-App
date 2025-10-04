import numpy as np

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import StratifiedKFold

import pyshark
import threading
import pickle
import io
import os
from sklearn.metrics import zero_one_loss, precision_score, recall_score, f1_score
from ast import literal_eval
from statistics import stdev, mean
import math
import matplotlib.pyplot as plt
import numpy as np

def classify(train_features, train_labels, test_features, test_labels):

    """Function to perform classification, using a 
    Random Forest. 

    Reference: https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.RandomForestClassifier.html
    
    Args:
        train_features (numpy array): list of features used to train the classifier
        train_labels (numpy array): list of labels used to train the classifier
        test_features (numpy array): list of features used to test the classifier
        test_labels (numpy array): list of labels (ground truth) of the test dataset

    Returns:
        predictions: list of labels predicted by the classifier for test_features

    Note: You are free to make changes the parameters of the RandomForestClassifier().
    """

    # Initialize a random forest classifier. Change parameters if desired.
    clf = RandomForestClassifier()
    # Train the classifier using the training features and labels.
    clf.fit(train_features, train_labels)
    # Use the classifier to make predictions on the test features.
    predictions = clf.predict(test_features)
    
    return predictions

def perform_crossval(features, labels, folds=10):

    """Function to perform cross-validation.
    Args:
        features (list): list of features
        labels (list): list of labels
        folds (int): number of fold for cross-validation (default=10)
    Returns:
        You can modify this as you like.
    
    This function splits the data into training and test sets. It feeds
    the sets into the classify() function for each fold. 

    You need to use the data returned by classify() over all folds 
    to evaluate the performance.         
    """

    kf = StratifiedKFold(n_splits=folds)
    labels = np.array(labels)
    features = np.array(features)
    step = 500
    nb_samples = range(step, math.ceil(len(labels) / step) * step, step)
    avgs = [0 for x in nb_samples]
    std_devs = [0 for x in nb_samples]

    for i in range(len(nb_samples)):
        accuracy = []
        f = features[:nb_samples[i]]
        l = labels[:nb_samples[i]]
        for train_index, test_index in kf.split(f, l):
            X_train, X_test = f[train_index], f[test_index]
            y_train, y_test = l[train_index], l[test_index]
            predictions = classify(X_train, y_train, X_test, y_test)
            # Fraction of packets guessed correctly
            accuracy.append(1 - zero_one_loss(labels[test_index], predictions))
        avgs[i] = sum(accuracy) / len(accuracy)
        std_devs[i] = np.std(accuracy)


    plt.errorbar(nb_samples, avgs, yerr = std_devs, fmt='ro', capsize=5, label='Prediction accuracy')

    plt.xlabel("Number of traces used")
    plt.ylabel("Accuracy")
    plt.title("Effect of the number of traces used on the accuracy of the prediction")
    plt.legend()
    plt.grid()
    plt.savefig("fingerprinting_plot.pdf")

    # compute F1, recall, precision with all samples
    f1_l = []
    recall_l = []
    precision_l = []
    for train_index, test_index in kf.split(features, labels):
        X_train, X_test = features[train_index], features[test_index]
        y_train, y_test = labels[train_index], labels[test_index]
        predictions = classify(X_train, y_train, X_test, y_test)
        f1_l.append(f1_score(labels[test_index], predictions, average="weighted"))
        recall_l.append(recall_score(labels[test_index], predictions, average="weighted"))
        precision_l.append(precision_score(labels[test_index], predictions, average="weighted"))
    print("F1 score avg: " + str(sum(f1_l) / len(f1_l)) + " std_dev: " + str(np.std(f1_l)))
    print("Recall score avg: " + str(sum(recall_l) / len(recall_l)) + " std_dev: " + str(np.std(recall_l)))
    print("Precision score avg: " + str(sum(precision_l) / len(precision_l)) + " std_dev: " + str(np.std(precision_l)))


def extract_features_one_directory(dir_number):
    """
    Helper function to extract the features from the traces of one data directory and save them to disk
    """
    nb_trace_files = 3000
    features = []
    file = open("data/data_" + str(dir_number) + "/labels.pickle", 'rb')
    labels = np.array(pickle.load(file)).flatten().tolist()
    file.close()
    for i in range(nb_trace_files):
        try:
            capture = pyshark.FileCapture(input_file="data/data_" + str(dir_number) + "/trace_"+str(i)+".pcapng")
            f = []
            nb_incoming_p = 0
            nb_outgoing_p = 0
            last_incoming = False
            outgoing_ordering_list = []
            outgoing_concentration_list = []
            outgoing_concentration_list_buffer = 0
            capture_list = list(capture)
            # remove packets which are not part of the same tcp communication
            last_packet_index = len(capture_list) - 1
            while(last_packet_index < 0):
                last_packet_index = len(capture_list) - 1
            while(literal_eval(capture_list[last_packet_index].tcp.time_relative) < 3):
                last_packet_index -= 1
            capture_list = capture_list[:last_packet_index]
            total_time = literal_eval(capture_list[len(capture_list) -1].tcp.time_relative)
            nb_packets_per_second_list = [0 for x in range(math.ceil(total_time))]
            nb_packet_exception = 0
            for p in capture_list:
                try:
                    if(p.ip.dst[:3] == "172"): # incoming packet
                        nb_incoming_p += 1
                        last_incoming = True
                    else: # outgoing packet
                        nb_outgoing_p += 1
                        outgoing_concentration_list_buffer += 1
                        if(last_incoming):
                            last_incoming = False
                            outgoing_ordering_list.append(nb_outgoing_p + nb_incoming_p)
                    if((nb_incoming_p + nb_outgoing_p) % 20 == 0):
                        outgoing_concentration_list.append(outgoing_concentration_list_buffer)
                        outgoing_concentration_list_buffer = 0
                    nb_packets_per_second_list[math.floor(literal_eval(p.tcp.time_relative))] += 1
                except Exception:
                    nb_packet_exception += 1

            total_nb_p = nb_incoming_p + nb_outgoing_p
            alternative_outgoing_concentration_list = [0 for x in range(20)]
            subset_size = max(math.floor(len(outgoing_concentration_list) / 20), 1)
            for j in range(len(outgoing_concentration_list)):
                alternative_outgoing_concentration_list[j % 20] += outgoing_concentration_list[j]
            if(len(alternative_outgoing_concentration_list) < 20): # ensure list length is 20
                alternative_outgoing_concentration_list.extend([0] * len(alternative_outgoing_concentration_list))
            nb_buckets = 10
            p_per_sec_concentration_list = [0 for x in range(nb_buckets)] # list of 10 buckets
            for s in range(len(nb_packets_per_second_list)):
                p_per_sec_concentration_list[s % nb_buckets] = nb_packets_per_second_list[s]
            
            if(i % 100 == 0):
                print("Progress dir " + str(dir_number) + " : " + str(i/nb_trace_files))
            if(nb_packet_exception > 0):
                print("Trace " + str(i) + " not complete: " + str(nb_packet_exception) + " packets malformed")
        except Exception:
            print("Unknown exception, skipping trace " + str(i))
            labels.pop(i)
        else:
            # use features from https://www.usenix.org/system/files/conference/usenixsecurity16/sec16_paper_hayes.pdf
            feature = [
                nb_incoming_p,
                nb_outgoing_p / total_nb_p,
                nb_incoming_p / total_nb_p,
                stdev(outgoing_ordering_list),
                nb_outgoing_p,
                sum(alternative_outgoing_concentration_list),
                mean(outgoing_ordering_list),
                nb_incoming_p + nb_outgoing_p + total_nb_p,
                total_nb_p
                ]
            feature.extend(alternative_outgoing_concentration_list)
            feature.extend(p_per_sec_concentration_list)
            assert(len(feature) == 39)
            features.append(feature)
        finally:
            try:
                capture.close()
            except:
                print("Close capture file exception, trace " + str(i))
    file = open("data/extracted_" + str(dir_number) + ".pickle", 'wb')
    pickle.dump((features, labels), file)
    file.close()

def extract_features():
    """
    Function to extract the features from the traces and save them on disk to avoid reprocessing
    """
    nb_data_dir = 4

    features = []
    labels = []

    if(not os.path.exists("data/extracted_0.pickle")):
        print("Extracting features (this can take a long time)")
        threads = []
        for h in range(nb_data_dir):
            t = threading.Thread(target=extract_features_one_directory, args=[h], daemon=True)
            t.start()
            threads.append(t)
        for t in threads:
            t.join()

    for k in range(nb_data_dir):
        file = open("data/extracted_" + str(k) + ".pickle", 'rb')
        (f, l) = pickle.load(file)
        file.close()
        features.extend(f)
        labels.extend(l)
    print("Extraction finished")
    return (features, labels)


def load_data():

    """Function to load data that will be used for classification.

    Args:
        You can provide the args you want.
    Returns:
        features (list): the list of features you extract from every trace
        labels (list): the list of identifiers for each trace
    
    An example: Assume you have traces (trace1...traceN) for cells with IDs in the
    range 1-N.  
    
    You extract a list of features from each trace:
    features_trace1 = [f11, f12, ...]
    .
    .
    features_traceN = [fN1, fN2, ...]

    Your inputs to the classifier will be:

    features = [features_trace1, ..., features_traceN]
    labels = [1, ..., N]

    Note: You will have to decide what features/labels you want to use and implement 
    feature extraction on your own.
    """

    (features, labels) = extract_features()
    used_samples = 11890 # can be reduced to go faster, max 11500
    return features[:used_samples], labels[:used_samples]

def main():

    """Please complete this skeleton to implement cell fingerprinting.
    This skeleton provides the code to perform classification 
    using a Random Forest classifier. You are free to modify the 
    provided functions as you wish.

    Read about random forests: https://towardsdatascience.com/understanding-random-forest-58381e0602d2
    """

    features, labels = load_data()
    perform_crossval(features, labels, folds=10)
    
if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)