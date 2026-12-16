### Tactical RMM Agent
https://github.com/amidaware/tacticalrmm

#### building the agent
```
env CGO_ENABLED=0 GOOS=<GOOS> GOARCH=<GOARCH> go build -ldflags "-s -w"
```

#### ONYST agent versions

The fourth field is the ONYST revision of the upstream agent. Update the executable
version and the Windows resource, manifest, and installer version together. Run
`go generate .` before compiling a Windows release to embed the version in the
PE file. Run `go test . ./agent -run '^Test(ReleaseVersionMetadata|CompareStableAgentVersions)$'`
before signing. See the
[ONYST release numbering guide](https://github.com/onyst-it/tacticalrmm/blob/master/docs/onyst-releases.md).
