#!/bin/bash
mc alias set myminio http://minio:9000 minioadmin ${MINIO_ROOT_PASSWORD}
mc mb myminio/sharepy-bucket || true
mc anonymous set none myminio/sharepy-bucket  # Bucket privé
mc admin user add myminio sharepyuser ${MINIO_APP_PASSWORD}
mc admin policy create myminio sharepy-policy /policy.json
mc admin policy attach myminio sharepy-policy --user sharepyuser
