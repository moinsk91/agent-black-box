#!/bin/sh
set -eu

if [ "$#" -ne 2 ]; then
    echo "usage: neo4j_offline_restore.sh DATABASE BACKUP_DIRECTORY" >&2
    exit 2
fi

database="$1"
backup_directory="$2"
dump_file="$backup_directory/$database.dump"

if [ ! -s "$dump_file" ]; then
    echo "Neo4j dump file missing or empty: $dump_file" >&2
    exit 3
fi

neo4j-admin database load \
    "$database" \
    --from-path="$backup_directory" \
    --overwrite-destination=true

echo "RestoreDatabase=$database"
echo "NEO4J_OFFLINE_RESTORE_OK"
