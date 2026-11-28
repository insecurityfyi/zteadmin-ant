---
title: Hypervisors and NAS
summary: Monitor and control Proxmox VMs and containers, and Synology storage, apps and backups.
keywords: proxmox, hypervisor, vm, virtual machine, container, lxc, node, migrate, clone, snapshot, backup, restore, console, synology, nas, dsm, volume, disk, smart, scrub, package, hyper backup, security advisor
---
# Hypervisors and NAS

## Hypervisors (Proxmox VE)

The **Hypervisors** menu appears once a Proxmox integration exists.

- **All virtual machines** lists every VM and container with live state, filters by cluster, node, type and state,
  and quick Start, Shut down, Reboot and Console buttons. Nodes are at the top.
- **Guests**, **Tasks** and **Cluster overview** are listed per cluster.

Click a guest for its page: live state, hardware, snapshots, backups and recent tasks. With control actions allowed,
admins get:

- **Power** buttons: start, shut down, reboot, stop, reset, pause, hibernate, resume.
- **Manage**: Back up now, Migrate (only nodes Proxmox says are possible are offered), Clone, CPU and memory, Grow a
  disk.
- **Danger zone** (only when the guest is stopped): Convert to template, Delete.

Long jobs run as Proxmox tasks, and the page shows the task's live log until it finishes. A node's page has its live
CPU, memory and load, its guests and storage, and **Shell**, **Start all**, **Stop all**, **Migrate all**, **Reboot
node** and **Shut down node**.

**Console** opens a text terminal in a pop-out window through the poller. Containers work straight away; VMs need a
serial port and a login prompt on it. **Console (Proxmox)** opens the graphical console in the Proxmox web UI, which
only works if your browser can reach the cluster.

Disruptive actions ask first. Rolling back a snapshot, converting to a template, deleting a guest and most node
actions need the VMID or node name typed in. Restores always create a **new** guest.

## NAS (Synology)

The **NAS** menu appears once a Synology integration exists. The NAS page has tabs:

| Tab | What it shows | Admin actions (when allowed) |
| --- | --- | --- |
| Overview | CPU, memory, network, storage and temperature, volumes, model and DSM version, UPS, Security Advisor, and **Needs attention** listing every problem in plain words | Reboot NAS, Shut down NAS (name typed) |
| Storage | Pools with RAID type, state and scrubbing, volumes with usage graphs, every disk; click a disk for live SMART | Run or stop scrubbing |
| Shares and snapshots | Shared folders and their newest snapshots | Take snapshot, delete unlocked snapshots |
| Packages and containers | Container Manager containers and compose projects, every package | Start, stop, restart |
| Virtual machines | VMs with state, vCPU and memory | Power on, shut down, power off |
| Backups | Hyper Backup tasks with destination, last result and next run | Back up now, cancel |
| Users and security | Security Advisor results, DSM update state, who is connected | Run scan now |

Data comes from the last sync. After an action the poller syncs the NAS again a few seconds later, so reload to see
the new state. VisCon1 doesn't install DSM or package updates; do those in DSM.
