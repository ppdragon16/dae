# Reload, Suspend and Die

dae supports configuration reloading, pausing without killing the process, and immediate termination.

## Reload

Reloading is faster than restarting and also refreshes all subscriptions, but existing connections may be interrupted. `dae reload` is not deprecated: it rebuilds the userspace control plane while retaining most of the eBPF/kernel datapath and map state.

Usage:

```shell
dae reload
```

## Suspend

It will be useful if you want to suspend dae temporarily and recover it later.

## Usage

```shell
dae suspend
```

If you want to recover, use reload:

```shell
dae reload
```

## Die

`dae die` sends SIGKILL to the daemon without running cleanup. The eBPF datapath
stays attached, so `global.unexpected_exit_behavior` decides what happens to
traffic. Use this to exercise the unexpected-exit policy or force an immediate
failover; the service manager must restart dae if you want it running again.

Usage:

```shell
dae die
```
