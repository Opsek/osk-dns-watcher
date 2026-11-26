# Entry points. Every tool runs in a container. The settings DOCKER,
# BUILD_FLAGS, LAB_ID, HOST_LAB_A, HOST_LAB_B, FUZZTIME, DOCKER_SOCK,
# SELFTEST, OSK_RELEASE and OSK_IMAGE reach the scripts through the
# environment (see dev/gate/bin/gate).
# HOST_LAB_A and HOST_LAB_B (default 8 and 9) are the two labs that the lab
# phase of make check starts besides LAB_ID; no other lab may use them.
# SELFTEST=skip leaves out the selftest phase (default run).
# OSK_RELEASE=<version> adds the release phase to make check: it checks the
# files in out/release/<version>/ and the image that their CONTENTS names.
# OSK_IMAGE is the name of that image. See release/README.md.
# make vulncheck scans for known vulnerabilities, with the network; so does
# every release run.
# make container makes only the build container, which the release commands
# need, and compiles nothing else.

OSK_IMAGE ?= ghcr.io/opsek/osk-dns-watcher

# make expands $(...) in a value that it passes on, so these reach the
# scripts as typed; the scripts refuse any text of another form.
override VERSION := $(value VERSION)
override OSK_RELEASE := $(value OSK_RELEASE)
override OSK_IMAGE := $(value OSK_IMAGE)
export VERSION OSK_RELEASE OSK_IMAGE

.PHONY: check build container vulncheck release image image-push image-digests verify-release lab-up lab-down

check:
	dev/gate/bin/gate

vulncheck:
	dev/gate/bin/gate vulncheck

build:
	dev/gate/bin/gate build

container:
	dev/gate/bin/gate container

release:
	release/build.sh "$$VERSION"

image:
	release/image.sh "$$VERSION"

image-push:
	release/image.sh "$$VERSION" push

verify-release:
	release/verify.sh "$$VERSION"

image-digests:
	release/digests.sh "$$VERSION"

lab-up:
	dev/lab/bin/lab up

lab-down:
	dev/lab/bin/lab down
