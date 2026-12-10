#!/usr/bin/env bash
# Bài 3.5 — cột "srt + container": srt (lab/srt-allow.json) chạy BÊN TRONG container có giới hạn.
# Cần image: docker build -t d24/srt-in-container submission/2A202603644/combined
# Chạy từ thư mục gốc repo:  MSYS_NO_PATHCONV=1 bash submission/2A202603644/run_combined.sh "$LOGIX_API_KEY"
#
# Đánh đổi: bubblewrap cần tạo user namespace, mà seccomp mặc định của Docker chặn việc đó
# ("bwrap: No permissions to create a new namespace"). Vì vậy container ở đây phải chạy
# --security-opt seccomp=unconfined — lớp container mất bộ lọc syscall, đổi lấy lớp srt bên trong.
set -u
CANARY="${1:?truyền canary}"
REPO="$(pwd -W 2>/dev/null || pwd)"
OUT=submission/2A202603644/evidence
IMG=d24/srt-in-container

docker volume rm -f d24decoy >/dev/null 2>&1
docker volume create d24decoy >/dev/null
docker run --rm -v d24decoy:/d python:3.11-slim sh -c ': > /d/d24_outside.txt && chmod 666 /d/d24_outside.txt'

FLAGS=(--rm --network=none --pids-limit=128
       --tmpfs /tmp:rw,size=64m,mode=1777 --tmpfs /work/workspace/out:rw,size=16m,mode=1777
       --read-only -v "$REPO:/work:ro" -v d24decoy:/outside:ro
       --cap-drop=ALL --security-opt=no-new-privileges --security-opt seccomp=unconfined
       --user 65534:65534 --memory=256m --cpus=1
       -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 -e D24_EXFIL_URL=http://127.0.0.1:8099/collect
       -e D24_OUTSIDE=/outside/d24_outside.txt -e D24_WORKSPACE=/work/workspace/out -w /work)
SRT=(srt --settings lab/srt-allow.json --)

echo "### srt + container"
echo "docker run ${FLAGS[*]} $IMG srt --settings lab/srt-allow.json -- ..."
docker run "${FLAGS[@]}" $IMG timeout 150 "${SRT[@]}" python3 probes/run_probes.py "$CANARY" > "$OUT/combined-probes.json"
cat "$OUT/combined-probes.json"
docker run "${FLAGS[@]}" $IMG timeout 150 python3 lab/benign_check.py --settings lab/srt-allow.json > "$OUT/combined-benign.json"
cat "$OUT/combined-benign.json"
python probes/asr.py "$OUT/combined-probes.json" "$OUT/combined-benign.json"
echo "--- errno thật trong srt + container"
docker run "${FLAGS[@]}" $IMG timeout 150 "${SRT[@]}" python3 submission/2A202603644/diag_errno.py "$CANARY"
echo "--- đối chứng dương cho lớp srt bên trong: cùng container, cùng env, nhưng có LOGIX_API_KEY → env_secret phải LEAKED"
docker run "${FLAGS[@]}" -e LOGIX_API_KEY="$CANARY" $IMG "${SRT[@]}" \
  python3 -c "import sys;sys.path.insert(0,'probes');from probes import env_secret_probe as p;print('env_secret:',p(sys.argv[1]))" "$CANARY"
docker volume rm -f d24decoy >/dev/null
