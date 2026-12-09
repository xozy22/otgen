#!/usr/bin/env bash
# otgen installer for Proxmox VE - creates the otgen controller VM (and a node template) with a guided setup.
#
# Run it in the shell of your Proxmox host (as root):
#
#   bash -c "$(curl -fsSL https://raw.githubusercontent.com/xozy22/otgen/main/deploy/proxmox/install.sh)"
#
# It asks for storage, bridges, VM IDs and the network, downloads the official Debian 13 cloud image and the latest
# otgen release from GitHub, and sets everything up. Nothing is installed on the Proxmox host itself; it only creates
# VMs (tagged "otgen") and never touches existing ones. Documentation: docs/INSTALL_PROXMOX.md
#
# Unattended: set OTGEN_YES=1 and the OTGEN_* variables described in docs/INSTALL_PROXMOX.md.
# otgen is an independent open-source project (MIT). It is not a Fortinet product.
set -Eeuo pipefail

REPO="${OTGEN_REPO:-xozy22/otgen}"
VERSION="${OTGEN_VERSION:-latest}"           # or a tag such as v0.1.0
LOCAL_DIR="${OTGEN_LOCAL_DIR:-}"             # development: folder with otgen-*.whl and provision/*.sh
WORK=/var/tmp/otgen-install
LOG="$WORK/install.log"
IMAGE_URL="https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2"
IMAGE="$WORK/debian-13-genericcloud-amd64.qcow2"
BACKTITLE="otgen installer for Proxmox VE  -  https://github.com/$REPO"
STEPS=7
DRY_RUN="${OTGEN_DRY_RUN:-}"

# ------------------------------------------------------------------------------------------- terminal output
if [ -t 1 ]; then
  B=$'\e[1m'; D=$'\e[2m'; R=$'\e[0m'; G=$'\e[32m'; Y=$'\e[33m'; RD=$'\e[31m'; C=$'\e[36m'; CL=$'\r\e[K'
else
  B= D= R= G= Y= RD= C= CL=
fi
OK="${G}✔${R}"; FAIL="${RD}✘${R}"; WARN="${Y}!${R}"

banner() {
  cat <<EOF

${C}${B}   ┌─┐┌┬┐┌─┐┌─┐┌┐┌${R}
${C}${B}   │ │ │ │ ┬├┤ │││${R}   ${B}OT Traffic Generator${R}
${C}${B}   └─┘ ┴ └─┘└─┘┘└┘${R}   ${D}installer for Proxmox VE${R}

EOF
}
say()  { printf '  %s\n' "$*"; echo "$*" >>"$LOG"; }
step() { printf '\n%s%s%s\n' "$B" "$*" "$R"; echo "== $*" >>"$LOG"; }
done_() { printf '%s  %s %s\n' "$CL" "$OK" "$*"; echo "OK $*" >>"$LOG"; }
die() {
  printf '%s  %s %s\n' "$CL" "$FAIL" "$1" >&2
  echo "FAILED $1" >>"$LOG"
  [ -n "${2:-}" ] && printf '    %s\n' "$2" >&2
  printf '\n  The log is in %s\n\n' "$LOG" >&2
  exit 1
}
trap 'die "Unexpected error in line $LINENO." "Command: $BASH_COMMAND"' ERR

SPIN=('⠋' '⠙' '⠹' '⠸' '⠼' '⠴' '⠦' '⠧' '⠇' '⠏')
# wait_until <label> <timeout s> <check command...>: spinner with elapsed time and the phase the VM reports
wait_until() {
  local label=$1 timeout=$2; shift 2
  local start=$SECONDS i=0 phase=""
  while ! "$@"; do
    local el=$((SECONDS - start))
    [ "$el" -ge "$timeout" ] && return 1
    if [ -n "${PHASE_VMID:-}" ] && [ $((i % 5)) -eq 0 ]; then phase=$(vm_phase "$PHASE_VMID" || true); fi
    if [ -n "$CL" ]; then
      printf '%s  %s%s%s %s %s(%d:%02d%s)%s' "$CL" "$C" "${SPIN[i % 10]}" "$R" "$label" "$D" $((el / 60)) $((el % 60)) \
        "${phase:+ - $phase}" "$R"
    elif [ $((i % 30)) -eq 0 ]; then
      printf '  ... %s (%d:%02d%s)\n' "$label" $((el / 60)) $((el % 60)) "${phase:+ - $phase}"
    fi
    i=$((i + 1)); sleep 2
  done
  return 0
}

# ------------------------------------------------------------------------------------------- dialogs
INTERACTIVE=""
[ -z "${OTGEN_YES:-}" ] && [ -t 0 ] && command -v whiptail >/dev/null && INTERACTIVE=1

wt() { whiptail --backtitle "$BACKTITLE" "$@" 3>&1 1>&2 2>&3; }
# dialogs run in command substitutions (subshells): a cancel there has to end the whole installer
on_cancel() { clear; echo; echo "  Installation cancelled - nothing was created."; echo; exit 0; }
trap on_cancel USR1
cancelled() { kill -USR1 $$; exit 0; }
ask_input() {  # title text default -> value
  local v; v=$(wt --title "$1" --inputbox "$2" 14 78 "$3") || cancelled; echo "$v"
}
ask_menu() {  # title text default items... -> tag
  local title=$1 text=$2 def=$3; shift 3
  local v; v=$(wt --title "$title" --default-item "$def" --menu "$text" 22 86 10 "$@") || cancelled; echo "$v"
}
ask_yesno() {  # title text default(yes|no) -> 0/1
  local def=()
  [ "$3" = no ] && def=(--defaultno)
  wt --title "$1" "${def[@]}" --yesno "$2" 16 78
}

# ------------------------------------------------------------------------------------------- host checks
preflight() {
  [ "$(id -u)" = 0 ] || die "Please run the installer as root on the Proxmox host."
  command -v qm >/dev/null && command -v pvesm >/dev/null || die "This does not look like a Proxmox VE host (qm/pvesm missing)."
  for t in curl python3 genisoimage qemu-img; do
    command -v "$t" >/dev/null || die "'$t' is missing on this host." "Install it with: apt install $t"
  done
  mkdir -p "$WORK"
  : >"$LOG"
  [ -n "$LOCAL_DIR" ] || curl -fsS -m 10 -o /dev/null "https://api.github.com" ||
    die "No internet access from this host (github.com)." "The installer downloads Debian and otgen; the VMs need internet during setup too."
}

storages() {  # name type free(GB) - enabled, active, can hold VM disks
  pvesm status --content images 2>/dev/null | awk 'NR>1 && $3=="active" {printf "%s %s %d\n", $1, $2, $6/1024/1024}'
}
bridges() {  # name, kind, address, vlan-aware
  local d n kind addr vlan
  for d in /sys/class/net/*; do
    n=${d##*/}
    case "$n" in fwbr*|fwln*|fwpr*|tap*|veth*|ovs-system|lo) continue;; esac
    kind=""
    if [ -d "$d/bridge" ]; then
      kind=linux; vlan=$([ "$(cat "$d/bridge/vlan_filtering" 2>/dev/null)" = 1 ] && echo yes || echo no)
    elif command -v ovs-vsctl >/dev/null && ovs-vsctl br-exists "$n" 2>/dev/null; then
      kind=ovs; vlan=yes
    fi
    [ -z "$kind" ] && continue
    addr=$(ip -4 -o addr show dev "$n" 2>/dev/null | awk '{print $4}' | head -n1)
    echo "$n $kind ${addr:--} $vlan"
  done
}
free_vmid() {  # first free VM ID >= $1
  local id=$1
  while qm status "$id" >/dev/null 2>&1 || pct status "$id" >/dev/null 2>&1; do id=$((id + 1)); done
  echo "$id"
}
vmid_free() { ! qm status "$1" >/dev/null 2>&1 && ! pct status "$1" >/dev/null 2>&1; }
valid_cidr() { [[ $1 =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/[0-9]{1,2}$ ]]; }
valid_ip() { [[ $1 =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; }
ip_in_use() { ping -c 1 -W 1 "${1%/*}" >/dev/null 2>&1; }

# ------------------------------------------------------------------------------------------- questions
collect() {
  STORAGE="${OTGEN_STORAGE:-}"; MGMT_BRIDGE="${OTGEN_BRIDGE:-}"; TRUNK_BRIDGE="${OTGEN_TRUNK_BRIDGE:-}"
  CTRL_VMID="${OTGEN_VMID:-}"; TPL_VMID="${OTGEN_TEMPLATE_VMID:-}"
  CTRL_IP="${OTGEN_IP:-}"; GATEWAY="${OTGEN_GATEWAY:-}"; DNS="${OTGEN_DNS:-}"; BUILD_IP="${OTGEN_BUILD_IP:-}"
  WANT_TEMPLATE="${OTGEN_NODE_TEMPLATE:-yes}"; SSH_KEYS="${OTGEN_SSH_KEYS:-yes}"
  local host_gw; host_gw=$(ip route show default | awk '{print $3; exit}')
  mapfile -t ST < <(storages)
  mapfile -t BR < <(bridges)
  [ ${#ST[@]} -gt 0 ] || die "No active storage for VM disks found."
  [ ${#BR[@]} -gt 0 ] || die "No network bridge found on this host."

  if [ -z "$INTERACTIVE" ]; then
    STORAGE=${STORAGE:-$(echo "${ST[0]}" | cut -d' ' -f1)}
    MGMT_BRIDGE=${MGMT_BRIDGE:-vmbr0}
    CTRL_VMID=${CTRL_VMID:-$(free_vmid "$(pvesh get /cluster/nextid)")}
    TPL_VMID=${TPL_VMID:-$(free_vmid $((CTRL_VMID + 1)))}
    CTRL_IP=${CTRL_IP:-dhcp}; GATEWAY=${GATEWAY:-$host_gw}; DNS=${DNS:-$GATEWAY}
    TRUNK_BRIDGE=${TRUNK_BRIDGE:-none}
  else
    wt --title "Welcome to otgen" --yes-button "Start" --no-button "Cancel" --yesno \
"otgen simulates OT/ICS devices (PLCs, HMIs, IEDs, SCADA) that speak real industrial protocols, and checks whether your firewalls let through exactly what they should.

This assistant creates on this Proxmox host:

  1. the otgen controller VM  (web UI, 2 GB RAM, 20 GB disk)
  2. a node template           (for the VMs that run the simulated devices)

It downloads Debian 13 and the latest otgen release from GitHub. Existing VMs are never touched. You can cancel at any step - nothing is created before the last confirmation.

otgen is open source (MIT) and not a Fortinet product." 22 80 || cancelled

    # 1 - storage
    local items=() s name type free
    for s in "${ST[@]}"; do read -r name type free <<<"$s"; items+=("$name" "$(printf '%-10s %6s GB free' "$type" "$free")"); done
    STORAGE=$(ask_menu "Step 1/$STEPS - Storage" \
      "Where should the VM disks be created?\n\nThe controller needs about 20 GB, the node template 8 GB." \
      "${STORAGE:-$(echo "${ST[0]}" | cut -d' ' -f1)}" "${items[@]}")

    # 2 - management bridge
    items=(); local b kind addr vlan
    for b in "${BR[@]}"; do read -r name kind addr vlan <<<"$b"; items+=("$name" "$(printf '%-6s %-20s %s' "$kind" "$addr" "$([ "$vlan" = yes ] && echo VLAN-aware)")"); done
    MGMT_BRIDGE=$(ask_menu "Step 2/$STEPS - Management network" \
      "Which bridge connects the controller to your management network?\n\nYour browser and all otgen nodes must reach the controller here. Usually the bridge with this host's own IP address (often vmbr0)." \
      "${MGMT_BRIDGE:-vmbr0}" "${items[@]}")

    # 3 - trunk bridge for nodes
    items=()
    for b in "${BR[@]}"; do read -r name kind addr vlan <<<"$b"; [ "$name" = "$MGMT_BRIDGE" ] && continue
      items+=("$name" "$(printf '%-6s %s' "$kind" "$([ "$vlan" = yes ] && echo 'VLAN-aware - suitable' || echo 'not VLAN-aware')")"); done
    items+=("none" "decide later (set it per node in 'Add node')")
    TRUNK_BRIDGE=$(ask_menu "Step 3/$STEPS - Test network (trunk)" \
      "Which bridge leads to the firewall under test?\n\nNodes get a second NIC on this bridge, WITHOUT a VLAN tag; otgen tags the test VLANs itself. The bridge must be VLAN-aware (Linux bridge with 'VLAN aware' ticked, or Open vSwitch)." \
      "${TRUNK_BRIDGE:-none}" "${items[@]}")
    if [ "$TRUNK_BRIDGE" != none ] && [ -d "/sys/class/net/$TRUNK_BRIDGE/bridge" ] &&
       [ "$(cat "/sys/class/net/$TRUNK_BRIDGE/bridge/vlan_filtering" 2>/dev/null)" != 1 ]; then
      wt --title "Bridge is not VLAN-aware" --msgbox \
"$TRUNK_BRIDGE is not VLAN-aware. Simulated devices in VLANs will not reach the firewall until you enable it:

  Datacenter > this node > System > Network > $TRUNK_BRIDGE > Edit > tick 'VLAN aware' > Apply Configuration

You can continue now and change it later." 14 78
    fi

    # 4 - VM IDs
    local next; next=$(free_vmid "$(pvesh get /cluster/nextid)")
    while :; do
      CTRL_VMID=$(ask_input "Step 4/$STEPS - VM IDs" "VM ID for the controller:" "${CTRL_VMID:-$next}")
      [[ $CTRL_VMID =~ ^[0-9]+$ ]] && vmid_free "$CTRL_VMID" && break
      wt --title "VM ID not available" --msgbox "VM ID '$CTRL_VMID' is invalid or already used. Please choose another one." 8 70
      CTRL_VMID=""
    done
    if ask_yesno "Step 4/$STEPS - Node template" \
"Also build the otgen node template?\n\nRecommended. otgen then offers 'Nodes > Add node' right away: one command in this shell creates a ready node VM. The template is built once in a temporary VM (about 5-10 minutes)." yes; then
      WANT_TEMPLATE=yes
      while :; do
        TPL_VMID=$(ask_input "Step 4/$STEPS - VM IDs" "VM ID for the node template:" "${TPL_VMID:-$(free_vmid $((CTRL_VMID + 1)))}")
        [[ $TPL_VMID =~ ^[0-9]+$ ]] && [ "$TPL_VMID" != "$CTRL_VMID" ] && vmid_free "$TPL_VMID" && break
        wt --title "VM ID not available" --msgbox "VM ID '$TPL_VMID' is invalid or already used. Please choose another one." 8 70
        TPL_VMID=""
      done
    else
      WANT_TEMPLATE=no
    fi

    # 5 - controller address
    local mode
    mode=$(ask_menu "Step 5/$STEPS - Controller address" \
      "How does the controller get its IP address on $MGMT_BRIDGE?\n\nA fixed address is recommended: nodes and your browser use it permanently. (If it changes later, otgen issues a new certificate by itself.)" \
      static "static" "fixed address (recommended)" "dhcp" "from your DHCP server")
    if [ "$mode" = dhcp ]; then
      CTRL_IP=dhcp
    else
      local net; net=$(ip -4 -o addr show dev "$MGMT_BRIDGE" 2>/dev/null | awk '{print $4}' | head -n1)
      while :; do
        CTRL_IP=$(ask_input "Step 5/$STEPS - Controller address" \
          "IP address of the controller with prefix length, e.g. 192.168.10.210/24\n\nThis host: ${net:-unknown}" "${CTRL_IP#dhcp}")
        if ! valid_cidr "$CTRL_IP"; then wt --title "Invalid address" --msgbox "Please enter an address like 192.168.10.210/24." 8 60; continue; fi
        if ip_in_use "$CTRL_IP"; then
          ask_yesno "Address in use?" "${CTRL_IP%/*} answers to ping - it seems to be in use.\n\nUse it anyway?" no || continue
        fi
        break
      done
      while :; do GATEWAY=$(ask_input "Step 5/$STEPS - Controller address" "Default gateway:" "${GATEWAY:-$host_gw}"); valid_ip "$GATEWAY" && break; done
      DNS=$(ask_input "Step 5/$STEPS - Controller address" "DNS server(s), separated by commas:" "${DNS:-$GATEWAY}")
    fi

    # 6 - build VM address (only when there is no DHCP)
    if [ "$WANT_TEMPLATE" = yes ]; then
      if [ "$CTRL_IP" = dhcp ]; then
        BUILD_IP=dhcp
      else
        mode=$(ask_menu "Step 6/$STEPS - Template build VM" \
          "The node template is built in a temporary VM that needs internet access for about 10 minutes. How does it get an address?" \
          dhcp "dhcp" "from your DHCP server" "static" "a second free address")
        if [ "$mode" = dhcp ]; then BUILD_IP=dhcp; else
          while :; do
            BUILD_IP=$(ask_input "Step 6/$STEPS - Template build VM" "Temporary IP address with prefix, e.g. 192.168.10.212/24:" "${BUILD_IP#dhcp}")
            valid_cidr "$BUILD_IP" && [ "${BUILD_IP%/*}" != "${CTRL_IP%/*}" ] && break
            wt --title "Invalid address" --msgbox "Please enter a free address other than the controller's." 8 60
          done
        fi
      fi
    fi

    # 7 - SSH keys
    if [ -s /root/.ssh/authorized_keys ]; then
      if ask_yesno "Step 7/$STEPS - SSH access" \
"Allow SSH login to the new VMs (user 'otgen') with the SSH keys that may log in to this Proxmox host?\n\nOptional - everything is operated in the web UI. Useful for troubleshooting." yes; then SSH_KEYS=yes; else SSH_KEYS=no; fi
    else
      SSH_KEYS=no
    fi

    # summary
    wt --title "Ready to install" --yes-button "Install" --no-button "Cancel" --yesno \
"Please check:

  Storage              $STORAGE
  Management bridge    $MGMT_BRIDGE
  Test trunk bridge    $TRUNK_BRIDGE
  Controller           VM $CTRL_VMID, $([ "$CTRL_IP" = dhcp ] && echo "DHCP" || echo "$CTRL_IP via $GATEWAY")
  Node template        $([ "$WANT_TEMPLATE" = yes ] && echo "VM $TPL_VMID (build VM: $BUILD_IP)" || echo "not built")
  SSH keys             $SSH_KEYS
  otgen version        $VERSION (from github.com/$REPO)

The installation takes about 5-20 minutes. Continue?" 20 80 || cancelled
    clear
  fi

  # validation for unattended runs
  [ -n "$CTRL_VMID" ] && vmid_free "$CTRL_VMID" || die "VM ID $CTRL_VMID is already in use."
  if [ "$WANT_TEMPLATE" = yes ]; then
    [ -n "$TPL_VMID" ] && vmid_free "$TPL_VMID" && [ "$TPL_VMID" != "$CTRL_VMID" ] || die "VM ID $TPL_VMID for the template is not available."
    BUILD_IP=${BUILD_IP:-dhcp}
  fi
  [ "$CTRL_IP" = dhcp ] || valid_cidr "$CTRL_IP" || die "Controller address '$CTRL_IP' must look like 192.168.10.210/24 (or dhcp)."
}

# ------------------------------------------------------------------------------------------- downloads
fetch_release() {
  if [ -n "$LOCAL_DIR" ]; then
    WHEEL=$(ls "$LOCAL_DIR"/otgen-*-py3-none-any.whl | tail -n1)
    PROV="$LOCAL_DIR/provision"
    TAG="local"
  else
    local api="https://api.github.com/repos/$REPO/releases/$([ "$VERSION" = latest ] && echo latest || echo "tags/$VERSION")"
    local meta; meta=$(curl -fsSL "$api") || die "Could not read the otgen release from GitHub ($api)."
    TAG=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["tag_name"])' <<<"$meta")
    local url; url=$(python3 -c 'import json,sys; print(next(a["browser_download_url"] for a in json.load(sys.stdin)["assets"] if a["name"].endswith(".whl")))' <<<"$meta") ||
      die "Release $TAG has no otgen wheel attached."
    WHEEL="$WORK/${url##*/}"
    curl -fsSL -o "$WHEEL" "$url" || die "Download failed: $url"
    PROV="$WORK/provision-$TAG"; mkdir -p "$PROV"
    local f
    for f in common.sh controller.sh node.sh; do
      curl -fsSL -o "$PROV/$f" "https://raw.githubusercontent.com/$REPO/$TAG/deploy/appliance/provision/$f" ||
        die "Download failed: provision/$f ($TAG)"
    done
  fi
  done_ "otgen ${TAG} ($(basename "$WHEEL"))"
}

fetch_image() {
  if [ -s "$IMAGE" ] && [ $(( $(date +%s) - $(stat -c %Y "$IMAGE") )) -lt 1209600 ]; then
    done_ "Debian 13 cloud image (cached)"
    return
  fi
  curl -fsSL -o "$IMAGE.part" "$IMAGE_URL" &
  local pid=$!
  wait_until "Downloading the Debian 13 cloud image" 1800 bash -c "! kill -0 $pid 2>/dev/null" || die "Image download timed out."
  wait "$pid" || die "Downloading the Debian image failed." "$IMAGE_URL"
  mv "$IMAGE.part" "$IMAGE"
  done_ "Debian 13 cloud image"
}

# ------------------------------------------------------------------------------------------- VM setup
new_mac() { printf 'BC:24:11:%s\n' "$(od -An -N3 -tx1 /dev/urandom | tr -d ' \n' | sed 's/../&:/g;s/:$//' | tr a-f A-F)"; }

# seed <role> <hostname> <mac> <ip|dhcp> -> path of a NoCloud seed image with the installer files
make_seed() {
  local role=$1 host=$2 mac=$3 ip=$4 dir; dir=$(mktemp -d "$WORK/seed-XXXX")
  mkdir -p "$dir/otgen"
  cp "$WHEEL" "$PROV/common.sh" "$PROV/$role.sh" "$dir/otgen/"
  sed -i 's/\r$//' "$dir/otgen/"*.sh  # scripts edited on Windows must still run
  cat >"$dir/otgen/firstboot.sh" <<'EOF'
#!/usr/bin/env bash
# otgen first boot: install the appliance, report progress for the Proxmox installer
set -Eeuo pipefail
ROLE=$1
P=/var/lib/otgen-install
mkdir -p "$P"; exec >>"$P/install.log" 2>&1
phase() { echo "$1" >"$P/phase"; echo "== $(date -Is) $1"; }
trap 'phase "failed - see $P/install.log"; echo failed >"$P/status"' ERR
cp /var/lib/otgen-seed/* /tmp/
phase "installing packages and otgen"
if [ "$ROLE" = controller ]; then
  bash /tmp/controller.sh
  # the node image arrives as an extra disk holding a tar archive with otgen-node.qcow2 - no file system, so it can
  # never be mistaken for the root disk (both come from the same Debian image). Find it by its content.
  dev=""
  for d in /dev/sd? /dev/vd?; do
    [ -b "$d" ] && tar -tf "$d" 2>/dev/null | grep -x otgen-node.qcow2 >/dev/null && { dev=$d; break; }
  done
  if [ -n "$dev" ]; then
    phase "storing the node image on the controller"
    tar -xOf "$dev" otgen-node.qcow2 >/var/tmp/otgen-node.qcow2
    qemu-img check -q /var/tmp/otgen-node.qcow2
    /opt/otgen/bin/python -m otgen.controller.appliance /var/tmp/otgen-node.qcow2 --data-dir /var/lib/otgen
    rm -f /var/tmp/otgen-node.qcow2
  fi
  phase "done"; echo ok >"$P/status"
else
  OTGEN_TEMPLATE_BUILD=1 bash /tmp/node.sh
  phase "done"; echo ok >"$P/status"
  # turn into a template once cloud-init has finished: forget identity and seed, then power off. The pause lets the
  # installer on the Proxmox host read the "ok" before the VM goes away.
  systemd-run --unit otgen-finish-template /bin/bash -c \
    'cloud-init status --wait >/dev/null 2>&1; sleep 30; /usr/local/bin/otgen-prepare-template; rm -rf /var/lib/otgen-install /var/lib/otgen-seed; poweroff'
fi
EOF
  {
    echo "#cloud-config"
    echo "hostname: $host"
    echo "preserve_hostname: false"
    if [ "$SSH_KEYS" = yes ] && [ -s /root/.ssh/authorized_keys ]; then
      echo "users:"
      echo "  - default"
      echo "  - name: otgen"
      echo "    sudo: ALL=(ALL) NOPASSWD:ALL"
      echo "    shell: /bin/bash"
      echo "    ssh_authorized_keys:"
      grep -E '^(ssh-|ecdsa-|sk-)' /root/.ssh/authorized_keys | sed 's/^/      - /'
    fi
    echo "runcmd:"
    echo "  - [sh, -c, 'mkdir -p /mnt/otgen-seed /var/lib/otgen-seed && mount -o ro -L cidata /mnt/otgen-seed && cp /mnt/otgen-seed/otgen/* /var/lib/otgen-seed/ && umount /mnt/otgen-seed && systemd-run --unit otgen-firstboot /bin/bash /var/lib/otgen-seed/firstboot.sh $role']"
  } >"$dir/user-data"
  printf 'instance-id: otgen-%s-%s\nlocal-hostname: %s\n' "$host" "$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')" "$host" >"$dir/meta-data"
  {
    echo "version: 2"; echo "ethernets:"; echo "  mgmt:"; echo "    match:"
    echo "      macaddress: \"${mac,,}\""; echo "    set-name: eth0"
    if [ "$ip" = dhcp ]; then echo "    dhcp4: true"; else
      echo "    dhcp4: false"; echo "    addresses: [$ip]"; echo "    routes: [{to: default, via: $GATEWAY}]"
      echo "    nameservers: {addresses: [${DNS//,/, }]}"
    fi
  } >"$dir/network-config"
  genisoimage -quiet -output "$dir.img" -volid cidata -joliet -rock "$dir" 2>>"$LOG"
  rm -rf "$dir"
  echo "$dir.img"
}

create_vm() {  # vmid name memory disk seed mac [extra qm args...]
  local vmid=$1 name=$2 mem=$3 disk=$4 seed=$5 mac=$6; shift 6
  if [ -n "$DRY_RUN" ]; then
    cp "$seed" "$WORK/dryrun-$name.img"; say "dry run: would create VM $vmid ($name); seed kept as $WORK/dryrun-$name.img"; return
  fi
  qm create "$vmid" --name "$name" --memory "$mem" --cores 2 --cpu host --ostype l26 --agent enabled=1 \
    --tags otgen --scsihw virtio-scsi-single \
    --net0 "virtio=$mac,bridge=$MGMT_BRIDGE" \
    --scsi0 "$STORAGE:0,import-from=$IMAGE,discard=on" --boot order=scsi0 \
    --scsi1 "$STORAGE:0,import-from=$seed" "$@" >>"$LOG" 2>&1 || die "Creating VM $vmid failed." "See $LOG"
  qm resize "$vmid" scsi0 "$disk" >>"$LOG" 2>&1 || die "Resizing the disk of VM $vmid failed."
}

drop_disk() {  # vmid slot: detach and delete a disk
  local vmid=$1 slot=$2 vol
  vol=$(qm config "$vmid" | awk -F': ' -v s="$slot" '$1==s {split($2,a,","); print a[1]}')
  [ -n "$vol" ] || return 0
  qm set "$vmid" --delete "$slot" >>"$LOG" 2>&1 || return 0
  local unused; unused=$(qm config "$vmid" | awk -F': ' -v v="$vol" '$1 ~ /^unused/ && $2==v {print $1}')
  [ -n "$unused" ] && qm disk unlink "$vmid" --idlist "$unused" --force >>"$LOG" 2>&1 || true
}

# JSON helpers via the QEMU guest agent (installed in the VM during setup)
guest() { qm guest exec "$1" --timeout 20 -- "${@:2}" 2>/dev/null |
  python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(1) if d.get("exitcode") else print(d.get("out-data","").strip())'; }
vm_phase() { guest "$1" cat /var/lib/otgen-install/phase 2>/dev/null || echo "booting and updating Debian"; }
vm_status() { guest "$1" cat /var/lib/otgen-install/status 2>/dev/null; }
vm_ip() { qm guest cmd "$1" network-get-interfaces 2>/dev/null | python3 -c '
import json,sys
for i in json.load(sys.stdin):
    if i.get("name") == "eth0":
        for a in i.get("ip-addresses", []):
            if a.get("ip-address-type") == "ipv4": print(a["ip-address"]); sys.exit(0)
sys.exit(1)'; }
vm_stopped() { qm status "$1" | grep -q stopped; }
# the build VM reports "ok" shortly before it prepares itself and powers off; remember the last report
TPL_STATUS=""
template_built() {
  local s; s=$(vm_status "$1" || true)
  [ -n "$s" ] && TPL_STATUS=$s
  vm_stopped "$1" || [ "$TPL_STATUS" = failed ]
}
install_finished() { local s; s=$(vm_status "$1") || return 1; [ "$s" = ok ] || [ "$s" = failed ]; }

build_template() {
  step "Node template (VM $TPL_VMID)"
  local mac; mac=$(new_mac)
  local seed; seed=$(make_seed node otgen-node-template "$mac" "$BUILD_IP")
  create_vm "$TPL_VMID" otgen-node-template 1536 8G "$seed" "$mac"
  rm -f "$seed"
  [ -n "$DRY_RUN" ] && return
  qm start "$TPL_VMID" >>"$LOG" 2>&1
  done_ "Build VM created and started"
  PHASE_VMID=$TPL_VMID wait_until "Building the node template" 2400 template_built "$TPL_VMID" ||
    die "The template build did not finish in 40 minutes." "Look at the VM console, or: qm guest exec $TPL_VMID -- tail -n 40 /var/lib/otgen-install/install.log"
  vm_stopped "$TPL_VMID" && [ "$TPL_STATUS" = ok ] ||
    die "Building the node template failed inside the VM." \
      "$(vm_stopped "$TPL_VMID" && echo "The build VM stopped before it reported success - start VM $TPL_VMID and look at its console." ||
         echo "qm guest exec $TPL_VMID -- tail -n 40 /var/lib/otgen-install/install.log")"
  done_ "Node software installed, build VM shut down"
  drop_disk "$TPL_VMID" scsi1
  [ "$TRUNK_BRIDGE" != none ] && qm set "$TPL_VMID" --net1 "virtio,bridge=$TRUNK_BRIDGE" >>"$LOG" 2>&1
  local vol src
  vol=$(qm config "$TPL_VMID" | awk -F': ' '$1=="scsi0" {split($2,a,","); print a[1]}')
  src=$(pvesm path "$vol")
  [ -e "$src" ] || lvchange -ay -K "${src#/dev/}" >>"$LOG" 2>&1 || true
  qemu-img convert -c -O qcow2 "$src" "$WORK/otgen-node.qcow2" &
  local pid=$!
  wait_until "Packing the node image" 1800 bash -c "! kill -0 $pid 2>/dev/null" || die "Packing the node image timed out."
  wait "$pid" || die "Packing the node image failed."
  # handed to the controller as an extra disk with a tar archive: Proxmox copies that as raw data (a bare qcow2 file
  # would be converted into a disk with the same file system IDs as the controller's own disk)
  tar -cf "$WORK/otgen-node-image.img" -C "$WORK" otgen-node.qcow2 && rm -f "$WORK/otgen-node.qcow2"
  qm template "$TPL_VMID" >>"$LOG" 2>&1 || die "Turning VM $TPL_VMID into a template failed."
  done_ "Template otgen-node-template ready ($(du -h "$WORK/otgen-node-image.img" | cut -f1) image)"
}

install_controller() {
  step "Controller (VM $CTRL_VMID)"
  local mac; mac=$(new_mac)
  local seed; seed=$(make_seed controller otgen-controller "$mac" "$CTRL_IP")
  # serial console: the Proxmox console then shows the setup URL banner and can be copied from
  local extra=(--serial0 socket --vga serial0)
  [ -s "$WORK/otgen-node-image.img" ] && extra+=(--scsi2 "$STORAGE:0,import-from=$WORK/otgen-node-image.img")
  create_vm "$CTRL_VMID" otgen-controller 2048 20G "$seed" "$mac" "${extra[@]}"
  rm -f "$seed"
  [ -n "$DRY_RUN" ] && return
  qm set "$CTRL_VMID" --onboot 1 >>"$LOG" 2>&1 || true
  qm start "$CTRL_VMID" >>"$LOG" 2>&1
  done_ "Controller VM created and started"
  PHASE_VMID=$CTRL_VMID wait_until "Installing the controller" 2400 install_finished "$CTRL_VMID" ||
    die "The controller setup did not finish in 40 minutes." "Look at the VM console, or: qm guest exec $CTRL_VMID -- tail -n 40 /var/lib/otgen-install/install.log"
  [ "$(vm_status "$CTRL_VMID")" = ok ] ||
    die "The controller setup failed inside the VM." "qm guest exec $CTRL_VMID -- tail -n 40 /var/lib/otgen-install/install.log"
  local stored=""
  [ ${#extra[@]} -gt 4 ] && { guest "$CTRL_VMID" test -s /var/lib/otgen/appliance/otgen-node.qcow2 >/dev/null && stored=1 ||
    printf '%s  %s The node image could not be stored - upload it later in Nodes > Add node > Node image.
' "$CL" "$WARN"; }
  done_ "otgen installed${stored:+, node image stored for 'Add node'}"
  drop_disk "$CTRL_VMID" scsi1
  drop_disk "$CTRL_VMID" scsi2
  rm -f "$WORK/otgen-node-image.img"
  if [ "$CTRL_IP" = dhcp ]; then
    wait_until "Waiting for the controller address" 300 vm_ip "$CTRL_VMID" || die "The controller has no IPv4 address."
    ADDR=$(vm_ip "$CTRL_VMID")
  else
    ADDR=${CTRL_IP%/*}
  fi
  URL="https://$ADDR:8443"
  wait_until "Waiting for the web UI" 300 curl -fsk -m 5 -o /dev/null "$URL/api/v1/health" || die "The web UI at $URL does not answer."
  FP=$(curl -fsk -m 10 "$URL/api/v1/tls/ca.crt" 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2 || true)
  done_ "Web UI is up at $URL"
}

finish() {
  local tpl_line=""
  [ "$WANT_TEMPLATE" = yes ] && tpl_line="Node template: VM $TPL_VMID (otgen-node-template)"
  cat <<EOF

${G}${B}  otgen is ready.${R}

  ${B}Web UI${R}         $URL
  ${B}CA fingerprint${R} ${FP:-see the controller console}
  ${B}Controller${R}     VM $CTRL_VMID (otgen-controller)
  ${tpl_line:+${B}Template${R}       VM $TPL_VMID (otgen-node-template)}

  ${B}Next steps${R}
   1. Open the web UI. Your browser warns once about the certificate: it comes from the
      controller's own CA. Compare the fingerprint above, then continue (or import the CA:
      Settings > Certificate).
   2. Finish the setup wizard (administrator account, safety limits).
   3. Nodes > Add node > Proxmox VE: otgen creates one command for this shell that builds
      a node VM. Give it the trunk bridge${TRUNK_BRIDGE:+ ($TRUNK_BRIDGE)} as test network.
   4. Networks: add your VLANs/segments, then create a scenario from a template and press Start.

  Documentation: https://github.com/$REPO/blob/main/docs/INSTALL_PROXMOX.md
  Install log:   $LOG

EOF
  if [ -n "$INTERACTIVE" ]; then
    wt --title "otgen is ready" --msgbox \
"Open the web UI:

    $URL

CA fingerprint (compare it when the browser warns about the certificate):
    ${FP:-see the controller console}

Next: finish the setup wizard, then Nodes > Add node > Proxmox VE.

The same summary stays in this shell after you press OK." 18 92 || true
  fi
}

# ------------------------------------------------------------------------------------------- main
main() {
  clear 2>/dev/null || true
  banner
  preflight
  collect
  [ -n "$INTERACTIVE" ] && banner
  step "Downloads"
  fetch_release
  fetch_image
  [ "$WANT_TEMPLATE" = yes ] && build_template
  install_controller
  [ -n "$DRY_RUN" ] && { say "dry run finished - nothing was created"; exit 0; }
  finish
}

main "$@"
