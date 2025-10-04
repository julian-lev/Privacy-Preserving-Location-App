import pyshark
import random
import client
import pickle
import io
import os
from subprocess import Popen

def main():

    features = []
    labels = []
    # attr_list taken from https://wiki.openstreetmap.org/wiki/Key:sport
    attr_list = ["bowling","aerobics","american_football","aikido","archery","athletics","australian_football","badminton","bandy","base","baseball","biathlon","billards","bmx","bobsleigh","boules","bowls","boxing","skateboard","ski_jumping","snooker","soccer","softball","speedway"]
    nb_traces = 3000
    h = 0
    while h < nb_traces:
        try:
            # start packet capture
            process = Popen(["tshark", "-i", "eth0", "-f", "tcp", "-w", "/client/data/trace_"+str(h)+".pcapng"])
            # do the protocol
            label = random.randrange(1, 101)
            client.main(["grid", str(label), "-T " + random.choice(attr_list), "-t"])
            # terminate packet capture
            process.terminate()
        except Exception:
            process.terminate()
            os.remove("/client/data/trace_"+str(h)+".pcapng")
            print("Exception handled")
        else:
            print("L: "+str(label))
            labels.append(label)
            h += 1
    file = open("data/labels.pickle", 'wb')
    pickle.dump(labels, file)
    file.close()
    
if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)