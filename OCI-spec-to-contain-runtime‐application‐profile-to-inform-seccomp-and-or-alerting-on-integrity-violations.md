# Brainstorm for extending OCI spec/ SBOM with runtime-security baseline profile

## Meet BoB : the Bill of Behaviour 

An OCI artefact comes with a baseline profile of `expected benign properties` such as sys-calls, caps, file-accesses, execs etc.
Standard k8s-policy agent can `ingest` this part of the OCI spec and compare it at runtime with `observed properties` such as sys-calls, caps, file-accesses, execs....      
The `observed properties` should be independent of k8s-versions/flavours and app-specifics.

> [!IMPORTANT]  
> PoC Live Lab now available [here](https://labs.iximiuz.com/courses/bill-of-behaviour-c070da3a/) WIP

<!--![image](https://github.com/user-attachments/assets/a62e0e08-4c88-4642-9644-a42a05141259)-->

![BoBhighres](https://github.com/user-attachments/assets/e0b3283f-aba7-4c73-90bd-960d4ffa3632)


Comment: Can it be directly converted in a seccomp profile ? Should it be? 

Testing: We need to systematically test on different k8s, different archs, different artefact types (container, helm-chart etc)

Should we also add network-endpoints that are known, such as?
```
apiVersion: spdx.softwarecomposition.kubescape.io/v1beta1
kind: KnownServer
metadata:
  name: github
spec:
- ipBlock: 142.250.1.100/24
  name: github-workflows
  server: github.com
```


## Requirements:
* format must be attachable to OCI artefact into a well-defined `section`
* OCI `section` must be readable by kubernetes elements (like a `policy-enforcer` or `policy-checker`)
* OCI-runtime-app-profile-spec needs a `name` and a `section` , and a set of `mandatory fields`
* `policy-enforcer/checker` component must be stateless
* `policy-enforcer/checker` should have toggle between `check` and `enforce` but otherwise be identical
* `policy-observer` component should be lightweight 
* `properties` must be analysed for broad coverage suitability: which types of properties can be used by `everyone`
* the sys-call portion must be analysed for conversion into `seccomp` profiles
* OCI `section` publishing must be includable in standard and accepted syntax like `docker push`
* the above must not violate any of the `SBOM` standards


## Ideation: Design
### 1) Process
1) Dev publishes updated OCI artefact via `docker push` (normal w/o modification)
2) Dev runs `spec-producer` and extracts the OCI `section` for runtime-app-profile-spec
3) Dev re-runs all the software production pipelines, incl the `OCI spec publish` 
4) SRE `installs update` to artefact via standard tooling 
5) SRE makes a choice between `policy-enforce` and `policy-check`
6) [assume the policy-checker/enforcer is already installed, otherwise install it]
7) `policy-checker` ingests new OCI-`section`
8) `policy-checker` [via k8s] instructs `policy-watcher` to watch
9) `policy-watcher` reports any unexpected `properties` to `policy-checker`
10) [if in enforcing mode] `policy-enforcer` does something blocking, like rollback `update` (4) 
11) `policy-watcher` 's reports on unexpected properties are available somewhere-standard (like in the logs), SRE looks at them and derives insight

#### PoC casting for a quick implementation
* 2 `spec-producer` : kubescape 's `application-profile`
* 3 `OCI spec publish` : "stuff" parts of the `application-profile` in a json, sign it (cosign) and push it to OCI registry (see analogue here https://falco.org/blog/gitops-your-falco-rules/ )
* 4 `install update`: kubectl apply `app-manifest` , kubectl apply `bob-crd`, kubectl apply `app-bob`
* 6 `policy-checker` : kubescape : in this fork, lets teach it to take an externally supplied `application-profile` . 
* 7 `policy-watcher` : kubescape: once we convinced it to accept the externally supplied info
* 8 `policy-enforcer` : this one is a bit dangerous, as we dont want to block production runtime processes just like that . Here, I wonder if a conversion into a seccomp profile `at deploy time` is a viable idea 


## Design Considerations
### Vendor Side
record -> attach -> sign -> ship
result: artefact in OCI registry

### Registry Side
JSON fields must contain following schema
```json
Field-ID | Explanation | Example| Default

```
### Consumer Side
Idea: create a generalized CRD that any eBPF profiler can read from / enforcer can check against



## Research Questions
1. Which type of applications can be baselined this way? 
2. How to produce baseline profiles for highly interactive applications such as Jupyter? What type of load-testing (or traffic replay) is required?
3. What are proper reactions and processes in case an anomaly is detected? In which cases (if any) should there be blocking behavior.

## Work in Progess

### Example app profile

```
Name:         replicaset-kubesploit-server-557cb8c98
Namespace:    demo
Labels:       kubescape.io/instance-template-hash=557cb8c98
              kubescape.io/workload-api-group=apps
              kubescape.io/workload-api-version=v1
              kubescape.io/workload-kind=Deployment
              kubescape.io/workload-name=kubesploit-server
              kubescape.io/workload-namespace=demo
              kubescape.io/workload-resource-version=1585275
Annotations:  kubescape.io/completion: complete
              kubescape.io/instance-id: apiVersion-apps/v1/namespace-demo/kind-ReplicaSet/name-kubesploit-server-557cb8c98
              kubescape.io/resource-size: 30
              kubescape.io/status: completed
              kubescape.io/wlid: wlid://cluster-honeycluster/namespace-demo/deployment-kubesploit-server
API Version:  spdx.softwarecomposition.kubescape.io/v1beta1
Kind:         ApplicationProfile
Metadata:
  Creation Timestamp:  2025-03-24T19:15:43Z
  Resource Version:    3
  UID:                 466cad94-b192-4e95-b803-6174a4986d53
Spec:
  Architectures:
    arm64
  Containers:
    Capabilities:
      SETGID
      SETPCAP
      SETUID
      SYS_ADMIN
    Endpoints:  <nil>
    Execs:
      Args:
        /bin/bash
        -c
         sleep infinity
      Path:  /bin/bash
      Args:
        /usr/bin/sleep
        infinity
      Path:  /usr/bin/sleep
      Args:
        /usr/bin/sh
        -c
        clear; (bash || ash || sh)
      Path:  /usr/bin/sh
      Args:
        /usr/bin/clear
      Path:  /usr/bin/clear
      Args:
        /usr/bin/groups
      Path:  /usr/bin/groups
      Args:
        /usr/bin/bash
      Path:  /usr/bin/bash
      Args:
        /usr/bin/dircolors
        -b
      Path:  /usr/bin/dircolors
      Args:
        ./kubesploitServer-Linux-x64
      Path:     ./kubesploitServer-Linux-x64
    Image ID:   ghcr.io/k8sstormcenter/kubesploit-server@sha256:eecbef48fd0d1d8f93e5f654e1f0fd27d186ca27ce14560cc25d1f1a35280800
    Image Tag:  ghcr.io/k8sstormcenter/kubesploit-server:latest
    Name:       kubesploit-server
    Opens:
      Flags:
        O_CLOEXEC
        O_DIRECT
        O_NONBLOCK
        O_RDONLY
      Path:  /
      Flags:
        O_RDWR
      Path:  /dev/pts/0
      Flags:
        O_RDWR
      Path:  /dev/pts/1
      Flags:
        O_CLOEXEC
        O_NOCTTY
        O_RDWR
      Path:  /dev/pts/ptmx
      Flags:
        O_NONBLOCK
        O_RDWR
      Path:  /dev/tty
      Flags:
        O_RDONLY
      Path:  /etc/bash.bashrc
      Flags:
        O_CLOEXEC
        O_RDONLY
      Path:  /etc/group
      Flags:
        O_RDONLY
      Path:  /etc/inputrc
      Flags:
        O_CLOEXEC
        O_RDONLY
      Path:  /etc/ld.so.cache
      Flags:
        O_CLOEXEC
        O_RDONLY
      Path:  /etc/nsswitch.conf
      Flags:
        O_CLOEXEC
        O_RDONLY
      Path:  /etc/passwd
      Flags:
        O_CLOEXEC
        O_RDONLY
      Path:  /proc/⋯
      Flags:
        O_CLOEXEC
        O_RDONLY
      Path:  /proc/⋯/fd
      Flags:
        O_CLOEXEC
        O_RDONLY
      Path:  /proc/⋯/kernel/cap_last_cap
      Flags:
        O_CLOEXEC
        O_RDONLY
      Path:  /proc/⋯/maps
      Flags:
        O_CLOEXEC
        O_RDONLY
      Path:  /proc/⋯/setgroups
      Flags:
        O_CLOEXEC
        O_RDONLY
      Path:  /proc/⋯/status
      Flags:
        O_RDONLY
      Path:  /root/.bashrc
      Flags:
        O_RDONLY
      Path:  /sys/kernel/mm/transparent_hugepage/hpage_pmd_size
      Flags:
        O_CLOEXEC
        O_RDONLY
      Path:  /usr/lib/aarch64-linux-gnu/libc.so.6
      Flags:
        O_CLOEXEC
        O_RDONLY
      Path:  /usr/lib/aarch64-linux-gnu/libtinfo.so.6.3
      Flags:
        O_RDONLY
      Path:  /usr/lib/terminfo/x/xterm
    Rule Policies:
      R0001:
      R0002:
      R0003:
      R0004:
      R0005:
      R0006:
      R0007:
      R0008:
      R0009:
      R0010:
      R0011:
      R1000:
      R1001:
      R1002:
      R1003:
      R1004:
      R1005:
      R1006:
      R1007:
      R1008:
      R1009:
      R1010:
      R1011:
      R1012:
      R1015:
    Seccomp Profile:
      Spec:
        Default Action:  
    Syscalls:
      brk
      capget
      capset
      chdir
      clone
      close
      connect
      copy_file_range
      dup
      dup3
      epoll_create1
      epoll_ctl
      epoll_pwait
      execve
      exit_group
      faccessat
      faccessat2
      fadvise64
      fcntl
      fstat
      fstatfs
      futex
      getcwd
      getdents64
      getegid
      geteuid
      getgid
      getgroups
      getpeername
      getpgid
      getpid
      getppid
      getrandom
      gettid
      getuid
      ioctl
      keyctl
      lseek
      madvise
      mmap
      mprotect
      munmap
      nanosleep
      newfstatat
      openat
      pipe2
      ppoll
      prctl
      pread64
      prlimit64
      pselect6
      read
      readlinkat
      rseq
      rt_sigaction
      rt_sigprocmask
      rt_sigreturn
      sched_getaffinity
      sched_yield
      sendmsg
      set_robust_list
      set_tid_address
      setgid
      setgroups
      setns
      setpgid
      setsid
      setuid
      sigaltstack
      socket
      statfs
      sysinfo
      tgkill
      uname
      unshare
      wait4
      write
      writev
Status:
Events:  <none>
```