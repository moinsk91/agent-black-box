#!/bin/sh
set -eu

if [ "$#" -ne 2 ]; then
    echo "usage: neo4j_offline_backup.sh DATABASE BACKUP_DIRECTORY" >&2
    exit 2
fi

database="$1"
backup_directory="$2"

mkdir -p "$backup_directory"

neo4j-admin database dump \
    "$database" \
    --to-path="$backup_directory" \
    --overwrite-destination=true

dump_file="$backup_directory/$database.dump"

if [ ! -s "$dump_file" ]; then
    echo "Neo4j dump file missing or empty: $dump_file" >&2
    exit 3
fi

sha256="$(sha256sum "$dump_file" | awk '{print $1}')"
size_bytes="$(wc -c < "$dump_file" | tr -d ' ')"

echo "BackupFile=$dump_file"
echo "BackupSHA256=$sha256"
echo "BackupSizeBytes=$size_bytes"
echo "NEO4J_OFFLINE_BACKUP_OK"
