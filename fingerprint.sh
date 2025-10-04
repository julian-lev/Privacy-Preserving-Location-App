#! /bin/bash
docker compose build
docker compose up -d
docker exec -w /server -t cs523-server python3 server.py setup -s key.sec -p key.pub -s key.sec -p key.pub -S bowling -S aerobics -S american_football -S aikido -S archery -S athletics -S australian_football -S badminton -S bandy -S base -S baseball -S biathlon -S billards -S bmx -S bobsleigh -S boules -S bowls -S boxing -S skateboard -S ski_jumping -S snooker -S soccer -S softball -S speedway
docker exec -w /server -t -d cs523-server python3 server.py run
sleep 5
docker exec -w /client -t cs523-client python3 client.py get-pk
docker exec -w /client -t cs523-client python3 client.py register -u your_name -S bowling -S aerobics -S american_football -S aikido -S archery -S athletics -S australian_football -S badminton -S bandy -S base -S baseball -S biathlon -S billards -S bmx -S bobsleigh -S boules -S bowls -S boxing -S skateboard -S ski_jumping -S snooker -S soccer -S softball -S speedway
docker exec -w /client -t cs523-client python3 collect_data.py > collect_data.log &
