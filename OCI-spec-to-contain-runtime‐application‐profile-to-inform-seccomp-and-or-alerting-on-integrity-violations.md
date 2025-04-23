# Brainstorm for extending OCI spec/ SBOM with runtime-security baseline profile

## Meet BoB : the Bill of Behaviour 

We propose:
That vendors ship their software (as OCI artefacts) with a baseline profile of `expected benign properties` such as sys-calls, caps, file-accesses, execs and known networks. The artefacts are signed, attested and published analog to SBOMs. When consumed by `customers`, the installment process of a `BoB` means the customer `inherits` the vendors `runtime rules`, requiring a few (optional) parameters. After a certain profiling time the customer can `confirm/accept` the runtime rule configuration on their system (or modify it). 

WIP:  
The `observed properties` should be independent of k8s-versions/flavours and app-specifics. We are currently comparing k3s, kind (arm and x86), GKE. Please reach out for verifying the approach on other k8s-flavours .

> [!IMPORTANT]  
> PoC Live Lab now available [here](https://labs.iximiuz.com/courses/bill-of-behaviour-c070da3a/) WIP / it is live edited

<!--![image](https://github.com/user-attachments/assets/a62e0e08-4c88-4642-9644-a42a05141259)-->

![BoBhighres](https://github.com/user-attachments/assets/e0b3283f-aba7-4c73-90bd-960d4ffa3632)





## Requirements:
* format must be attachable to OCI artefact into a well-defined `section` using a `predicate`
* OCI `section` must be pulled by standard k8s tooling and unpacked
* OCI-runtime-app-profile-spec needs a `name` and a `section` , and a set of `mandatory fields` (see below)
* `behaviour-observer` component should be eBPF and receive a `spec` of what it must do 
* `BoB install process` must never be blocking, must not inconvience the user
* `BoB customization` users must be able to accept/reject/modify their runtime-artefact-rules. Good defaults for big distros (like GKE/AKS) should be shipped 
* `policy-observer` should be based on existing standards/toolings. Some rule engine
* `properties` must be analysed for broad coverage suitability: which types of properties can be used by `everyone`
* the sys-call portion must be analysed for conversion into `seccomp` profiles
* OCI `section` publishing must be includable in standard and accepted syntax like `docker build --bob=true push`
* the above must not violate any of the `SBOM` standards


## Ideation: Design
### 1) Process
1) Vendor-Dev publishes updated OCI artefact via `docker push` (normal w/o modification)
2) Vendor-Dev runs `spec-producer` during load-testing and extracts the OCI `section` for runtime-app-profile-spec
3) Vendor-Dev re-runs all the software production pipelines, incl the `OCI spec publish` , incl signature, attestation etc
4) Customer-SRE `installs update` to artefact via standard tooling 
5) Customer-SRE may set some parameters
6) [assume the behaviour-observer is already installed, otherwise install it]
7) `policy-checker` ingests new OCI-`section = bob` and applies it to the Customer cluster
8) `behaviour-observer` reports its observed `properties` and Customer-SRE can `confirm` the integrity or `reject/edit`
9) Customer-SRE has concluded `installation process` and `behaviour-observer` continues to report any unexpected `properties` to `policy-checker`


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

Highlevel:
```yaml
Executables: Paths and arguments of executables that are expected to run.
Network Connections: Expected network connections (IP addresses, DNS names, ports, protocols).
File Access: Expected file access patterns (paths, read/write). 
System Calls: Expected system calls.
Capabilities: Expected Linux capabilities. #TBC differs accross containerruntimes -> TODO recapture the profile, check the image sha
Image information: Image ID, Image Tag.
```

Here is a concrete Sketch with Comments 

```json
{
  "version": "1.0",
  "image_id": "docker.io/amitschendel/ping-app@sha256:99fe0f297bbaeca1896219486de8d777fa46bd5b0cabe8488de77405149c524d", # this will differ for arch as well
  "image_tag": "docker.io/amitschendel/ping-app:latest",
  "architectures":  "amd64",
  "executables": [
    {
      "path": "/bin/ping",
      "args": ["-c", "4", "placeholder maybe CIDR regex"]
    },
    {
      "path": "/bin/sh",
      "args": ["-c", "ping placeholder"] TODO: test or dig through the code if a regex works here, else we need to remove the args, or ask vendors to remove such non-generic pieces themselves. Probably good to let vendors commit to as much as possible
    }
  ],
  "file_access": [
    {
      "path": "/var/www/html/ping.php",
      "flags": ["O_RDONLY"]
    },
    {
      "path": "/lib/x86_64-linux-gnu/libc-2.31.so", TODO: think if there are cases when dynamic linking would be using something non-deterministic , thinking how podman or singularity could be doing things differently , are those relevant?
      "flags": ["O_CLOEXEC", "O_RDONLY"]
    },
    {
      "path": "/lib/aarch64-linux-gnu/libc-2.31.so", HERE you see how glibc is being called between x86 and arm
      "flags": ["O_CLOEXEC", "O_RDONLY"]
    }
  ],
  "system_calls": [
    "accept4",
    "access",
    "arch_prctl",
    "brk",
    "capget",
    "capset",
    "chdir",
    "clone",
    "close"
  ],
  "capabilities": [. # TODO: repeat exercise with app that does `not` use the os directly. 
    "NET_RAW",       # the ping capabilities are inherited from the os that its executed on. We hope that proper apps dont use os.util , but if they do, the capabilities will not translate across OSs, not even across nodes of different type in the same cluster
    "SETUID"
  ],
  "endpoints": [
    {
      "direction": "inbound",
      "endpoint": ":<PORT>/ping.php",
      "headers": {
        "Host": "probably wont be generic"
      },
      "internal": false,
      "methods": [
        "GET"
      ]
    },
    {
      "direction": "outbound",
      "endpoint": "k8sstormcenter.com:443",
      "protocol": "tcp",
      "internal": false,
      "methods": [
        "LETS RECORD AN EXAMPLE"
      ]
    },
    {
      "direction": "outbound",
      "endpoint": "k8sstormcenter.com",
      "protocol": "udp",
      "internal": false,
      "methods": [
        "DNS_QUERY"
      ],
      "dns": {
        "query_type": "A",
        "query_name": "k8sstormcenter.com",
        "response": {
          "answer": [
            {
              "name": "k8sstormcenter.com",
              "type": "A",
              "ttl": 300,
              "data": "192.168.1.100" # If vendors have known static addresses, this can be supplied as IPv4. TODO: add more examples for network (as they ll frequently change)
            }
          ]
        }
      }
    }
  ]
}
```



Kubescapes profile is not a yaml, it needs to be mapped, too.
### Consumer Side
Idea: create a generalized CRD that any eBPF profiler can read from / enforcer can check against



## Open Questions
1. Which type of applications can be baselined this way? 
2. How to produce baseline profiles for highly interactive applications such as Jupyter? What type of load-testing (or traffic replay) is required?
3. What are proper reactions and processes in case an anomaly is detected? In which cases (if any) should there be blocking behavior.
4. Should we create seccomp profiles directly on vendor side, as well. Who has tried this? Why is this not being done?
5. Should we also add network-endpoints that are known, such as?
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
## Work in Progess

### Example app profile

Not forget that there are global rules (for kubescape) and we must set them to NIL to get the full profile/anomaly.
TODO: confirm with someone from kubescape/gadget that we are not making any implicit assumptions here

```
Name:         pod-ping-app
Namespace:    default
Labels:       kubescape.io/workload-api-version=v1
              kubescape.io/workload-kind=Pod
              kubescape.io/workload-name=ping-app
              kubescape.io/workload-namespace=default
              kubescape.io/workload-resource-version=1966
Annotations:  kubescape.io/completion: partial
              kubescape.io/instance-id: apiVersion-v1/namespace-default/kind-Pod/name-ping-app
              kubescape.io/resource-size: 9
              kubescape.io/status: completed
              kubescape.io/wlid: wlid://cluster-honeycluster/namespace-default/pod-ping-app
API Version:  spdx.softwarecomposition.kubescape.io/v1beta1
Kind:         ApplicationProfile
Metadata:
  Creation Timestamp:  2025-04-15T19:47:13Z
  Resource Version:    4
  UID:                 08396cda-4519-48ce-9c7c-9d530a19123a
Spec:
  Architectures:
    amd64
  Containers:
    Capabilities:
      NET_RAW
      SETUID
    Endpoints:
      Direction:  inbound
      Endpoint:   :32132/ping.php
      Headers:
        Host:
          172.16.0.2:32132
      Internal:  false
      Methods:
        GET
    Execs:
      Args:
        /bin/sh
        -c
        ping -c 4 172.16.0.2
      Path:  /bin/sh
      Args:
        /bin/ping
        -c
        4
        172.16.0.2
      Path:     /bin/ping
    Image ID:   docker.io/amitschendel/ping-app@sha256:99fe0f297bbaeca1896219486de8d777fa46bd5b0cabe8488de77405149c524d
    Image Tag:  docker.io/amitschendel/ping-app:latest
    Name:       ping-app
    Opens:
      Flags:
        O_CLOEXEC
        O_RDONLY
      Path:  /usr/lib/x86_64-linux-gnu/libunistring.so.2.1.0
      Flags:
        O_RDONLY
      Path:  /var/www/html/ping.php
      Flags:
        O_CLOEXEC
        O_RDONLY
      Path:  /etc/ld.so.cache
      Flags:
        O_CLOEXEC
        O_RDONLY
      Path:  /lib/x86_64-linux-gnu/libc-2.31.so
      Flags:
        O_CLOEXEC
        O_RDONLY
      Path:  /lib/x86_64-linux-gnu/libcap.so.2.44
      Flags:
        O_CLOEXEC
        O_RDONLY
      Path:  /usr/lib/x86_64-linux-gnu/libidn2.so.0.3.7
      Flags:
        O_CLOEXEC
        O_RDONLY
      Path:  /lib/x86_64-linux-gnu/libresolv-2.31.so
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
      R1030:
    Seccomp Profile:
      Spec:
        Default Action:  
    Syscalls:
      accept4
      access
      arch_prctl
      brk
      capget
      capset
      chdir
      clone
      close
      connect
      dup2
      execve
      exit_group
      fcntl
      fstat
      getcwd
      getegid
      geteuid
      getgid
      getpid
      getppid
      getrandom
      getsockname
      getsockopt
      getuid
      ioctl
      lstat
      mmap
      mprotect
      munmap
      openat
      pipe2
      poll
      prctl
      prlimit64
      read
      recvmsg
      rt_sigaction
      rt_sigprocmask
      rt_sigreturn
      select
      sendto
      setitimer
      setsockopt
      setuid
      shutdown
      socket
      stat
      times
      vfork
      wait4
      write
      writev
Status:
Events:  <none>
```