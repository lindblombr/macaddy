# static-site pipeline: apple container build -> kiac load image -> helm.
#
# Usage:
#   make image TAG=v1        # build localhost/static-site:TAG from site/
#   make load  TAG=v1        # kiac load image into every node (cluster: dev)
#   make install TAG=v1      # helm upgrade --install with assetImage set
#   make template TAG=v1     # render manifests locally (no cluster needed)
#   make lint                # helm lint + template dry validation

TAG ?= latest
CLUSTER ?= dev
RELEASE ?= static-site
ASSET_IMAGE := localhost/static-site:$(TAG)

.PHONY: image load install template lint clean

image:
	container build -t $(ASSET_IMAGE) .

load: image
	kiac load image --name $(CLUSTER) $(ASSET_IMAGE)

install:
	helm upgrade --install $(RELEASE) ./chart \
		--set assetImage=$(ASSET_IMAGE)

template:
	helm template $(RELEASE) ./chart --set assetImage=$(ASSET_IMAGE)

lint:
	helm lint ./chart --set assetImage=$(ASSET_IMAGE)

clean:
	container image delete $(ASSET_IMAGE) 2>/dev/null || true
