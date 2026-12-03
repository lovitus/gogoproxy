#!/usr/bin/env bash
set -euo pipefail
cd "$GITHUB_WORKSPACE/.github/replay"
printf '%s\n' \
  '4d84d161779622bfc524bc21820186b2d7ef6636a220d864291c346612aa6b3a  dec01.patch' \
  'b14379f140f5b5c95707edef0a1efca5256e862b493df365e0dd6650d44aa013  tcp-before.patch' \
  'e29d4683ef1c665373e0c35d76b0c0e0a5c0e8cb8466e6510712261ab2ffaa1a  hosted-go-replay.sh' |
  sha256sum --check --status
for phase in "$@"; do
  case "$phase" in
    frozen) expected=159a010c2ebcd1886cee91dcb1b569b563eaeb7a42ab37bd11df7f7192fd1af1 ;;
    dec01) expected=8b6687ad42e72de153e6166d5a5a0424e399562026839727aa5a9372093d78cd ;;
    tcp-before) expected=9b2fe0458b20dab2452c94734bcf2f7b66ad41ecd92ccecf83308288327028fc ;;
    *) exit 2 ;;
  esac
  root="$RUNNER_TEMP/$phase"
  mkdir -- "$root"
  git -C "$GITHUB_WORKSPACE" archive efbe8a029f9b510a2163de46357dc334626ed8cc | tar -xf - -C "$root"
  if [[ $phase != frozen ]]; then
    git -C "$root" apply "$GITHUB_WORKSPACE/.github/replay/$phase.patch"
  fi
  actual=$(cd "$root" && find . -type f -printf '%P\0' | LC_ALL=C sort -z |
    xargs -0 -r sha256sum -- | sha256sum)
  [[ ${actual%% *} == "$expected" ]] || { echo "$phase manifest mismatch" >&2; exit 1; }
done
