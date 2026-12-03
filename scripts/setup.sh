#!/bin/bash
# Fresh start: rebuilds the cluster and images from scratch.
# Use this every time the codespace starts.
set -e

echo "1/4 Removing old cluster..."
k3d cluster delete fyp || true

echo "2/4 Creating new cluster..."
k3d cluster create fyp
kubectl wait --for=condition=Ready node --all --timeout=120s

echo "3/4 Building images..."
docker builder prune -af
docker build -t protected-api ./protected-system/api
docker build -t attacker ./attacker
docker build -t detector ./detector

echo "4/4 Importing images into the cluster..."
k3d image import protected-api attacker detector -c fyp

echo "Ready. Now start the pods with kubectl apply."
