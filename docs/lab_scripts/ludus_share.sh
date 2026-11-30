#!/usr/bin/env bash

ludus_share () {
  local ludus_share="${1}"
  if [[ "${ludus_share}" == "mount" ]]; then
    mkdir -p "$HOME/readonlyshare" "$HOME/readwriteshare"
    sudo mount -t cifs //192.0.2.3/readonlyshare "$HOME/readonlyshare"
    sudo mount -t cifs //192.0.2.3/readwriteshare "$HOME/readwriteshare"
  elif [[ "${ludus_share}" == "umount" ]]; then
    sudo umount "$HOME/readonlyshare"
    sudo umount "$HOME/readwriteshare"
  else
    echo "ludus_share [mount|umount] - Mounts/Unmounts ludus share"
  fi
}