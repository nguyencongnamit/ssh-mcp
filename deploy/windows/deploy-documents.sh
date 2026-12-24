#!/usr/bin/env bash
# Create or update the ssh-mcp Windows SSM documents in one account and
# region. Run by an AWS admin (the ssh-mcp server role is denied document
# writes), from a directory written by `ssh-mcp windows documents -out DIR`.
#
#   ./deploy-documents.sh DIR --region us-east-1 [--profile admin] [--dry-run]
#
# Each document becomes a new version and that version becomes the default,
# because SendCommand runs the default version and the server pins its hash.
# The script then checks every hash in AWS against DIR/hashes.txt.
# Rollback: the previous version is kept; set it back as the default with
#   aws ssm update-document-default-version --name NAME --document-version N
# (calls then fail closed until the server runs a binary that pins it).
set -euo pipefail
DIR=${1:?usage: deploy-documents.sh DIR --region R [--profile P] [--dry-run]}; shift
AWSARGS=() DRY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --region|--profile) AWSARGS+=("$1" "$2"); shift 2 ;;
    --dry-run) DRY=1; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[ -f "$DIR/hashes.txt" ] || { echo "$DIR/hashes.txt missing; run ssh-mcp windows documents -out $DIR" >&2; exit 1; }

while read -r want name; do
  [[ "$name" =~ ^[A-Za-z0-9_.-]{3,128}$ ]] || { echo "bad name $name" >&2; exit 1; }
  file="$DIR/$name.json"
  got=$(shasum -a 256 "$file" | awk '{print $1}')
  [ "$got" = "$want" ] || { echo "$file does not match hashes.txt" >&2; exit 1; }
  if aws ssm describe-document "${AWSARGS[@]}" --name "$name" --output json >/dev/null 2>&1; then
    cur=$(aws ssm describe-document "${AWSARGS[@]}" --name "$name" --query 'Document.Hash' --output text)
    if [ "$cur" = "$want" ]; then echo "same     $name"; continue; fi
    echo "update   $name"
    [ "$DRY" = 1 ] && continue
    # shellcheck disable=SC2016 # $LATEST is a literal SSM keyword
    ver=$(aws ssm update-document "${AWSARGS[@]}" --name "$name" --document-format JSON --document-version '$LATEST' \
      --content "file://$file" --query 'DocumentDescription.DocumentVersion' --output text)
    aws ssm update-document-default-version "${AWSARGS[@]}" --name "$name" --document-version "$ver" >/dev/null
  else
    echo "create   $name"
    [ "$DRY" = 1 ] && continue
    aws ssm create-document "${AWSARGS[@]}" --name "$name" --document-type Command --document-format JSON \
      --content "file://$file" --tags Key=managed-by,Value=ssh-mcp >/dev/null
  fi
done < "$DIR/hashes.txt"

[ "$DRY" = 1 ] && exit 0
echo "==> verify"
fail=0
while read -r want name; do
  cur=$(aws ssm describe-document "${AWSARGS[@]}" --name "$name" --query 'Document.Hash' --output text)
  if [ "$cur" = "$want" ]; then echo "ok       $name"; else echo "MISMATCH $name aws=$cur want=$want"; fail=1; fi
done < "$DIR/hashes.txt"
exit $fail
