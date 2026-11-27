# CNB 流水线最佳实践

> `cnb-pipeline` 的按需分册：**配置骨架与选型模式**。写/改 `.cnb.yml` 需要落笔某个模式时再读本章。
> 平台事实（字段名、变量清单、插件参数）以 `cnb-docs` 现查为准。

## 本册章节

- [复用机制：锚点、`!reference` 与 `.ci/` 拆分](#复用机制锚点reference-与-ci-拆分)
- [多模块编排与 Monorepo](#多模块编排与-monorepo)
- [常见配置模式](#常见配置模式)

---


## 复用机制：锚点、`!reference` 与 `.ci/` 拆分

### 同文件复用：YAML 锚点

以 `.` 开头的 key 作可复用片段，不被识别为分支名。

```yaml
.node-env: &node-env
  docker:
    image: node:20
    volumes:
      - node_modules

.install: &install
  name: install
  script: npm ci

main:
  push:
    - <<: *node-env
      stages:
        - *install
        - name: build
          script: npm run build
  pull_request:
    - <<: *node-env
      stages:
        - *install
        - name: test
          script: npm test
```

### 跨文件复用：`.ci/` 目录 + `!reference`

配置超过 150 行时，按「功能 + 触发事件」拆分。每个文件只做一件事，文件名即职责。

```
.cnb.yml                    # 仅 include 列表
.ci/
├── .shared-config.yml      # 公共配置（Docker 环境、Go 环境、Node 安装等）
├── .variables.yml          # 全局变量（webhook robot ID 等）
├── .docker-build.yml       # Docker 镜像构建
├── .pr.yml                 # PR 检查
├── .push-deploy-dev.yml    # push → dev 部署
├── .deploy.yml             # 生产/staging 部署
├── .tag-push.yml           # tag 发版
└── .e2e-test.yml           # E2E 测试
```

公共配置以 `.` 开头定义，业务文件用 `!reference` 引用；同文件内仍可用锚点，两者可混用：

```yaml
# .ci/.shared-config.yml — 被其他文件通过 !reference 跨文件引用
.docker-config:
  build:
    dockerfile: .ide/Dockerfile
  volumes:
    - node_modules/.cache

.go-env: &go-env
  GOPROXY: https://goproxy.cn,direct

# .ci/.variables.yml — 集中管理全局常量，支持多级路径引用
.wecom:
  warrior_robot: 2dfe45f7-xxxx-xxxx

# .ci/.push-deploy-dev.yml — 引用公共配置
.deploy-dev: &deploy-dev
  name: deploy-dev
  docker: !reference [.docker-config]           # 引用整个对象
  env: !reference [.go-env]
  lock: { key: deploy-dev, wait: true, cancel-in-wait: true }
  stages:
    - name: build
      script: npm run build
  failStages:
    - name: notify failure
      image: tencentcom/wecom-message
      settings:
        robot: !reference [.wecom, warrior_robot]  # 多级路径引用标量
        content: "部署失败: $CNB_BUILD_ID"

main:
  push:
    deploy-dev: *deploy-dev        # 同文件内用 YAML 锚点引用
```

模板继承时，同文件用 `&锚点` + `<<: *锚点`，跨文件用 `!reference` 引用公共配置：

```yaml
.docker-build-base: &docker-build-base
  services:
    - docker
  docker: !reference [.docker-config]       # 跨文件引用
  runner:
    cpus: 16

.docker-build-stages: &docker-build-stages
  - name: docker build
    script: make $MODULE_NAME

.frontend-build: &frontend-build
  <<: *docker-build-base                    # 继承基础模板
  stages:
    - name: build frontend
      script: npm run build
    - *docker-build-stages                  # 锚点引用通用步骤
```

**合并规则**：数组追加，对象同名键后者覆盖，本地优先。
**引用源 key 以 `.` 开头**（如 `.docker-config`）；`!reference` 键名全局唯一，跨文件共享时加前缀。

| 机制 | 作用范围 | 用途 | 语法 |
|------|---------|------|------|
| YAML 锚点 `&`/`*` | 同文件内 | 定义+引用模板，支持 `<<:` 合并展开 | `&name` 定义，`*name` 引用，`<<: *name` 合并 |
| `!reference` | 跨文件（通过 include） | 引用值（标量/数组/对象），不支持合并展开 | `!reference [.key]` 或 `!reference [.key, subkey]` |
| `.` 开头的 key | 全局 | 不被识别为分支名，专作引用源 | `.docker-config:`、`.wecom:` |

> `include` 支持跨仓库远程引用（`https://cnb.cool/<org>/<repo>/-/blob/main/x.yml`），
> 业务仓库通过 `!reference` 引用模板中 `.` 开头的 key——**跨文件引用靠 `!reference`，锚点跨文件失效**。合并细节查官方简化配置文档。

---

## 多模块编排与 Monorepo

多个模块/服务在同一仓库（Monorepo）时，用 `ifModify` + `CNB_PIPELINE_KEY` +
`cnb:resolve`/`cnb:await` 实现**按需构建 + 编排部署**。

- `CNB_PIPELINE_KEY`：对象形式下为流水线 key 名（如 `frontend`），数组形式下为自动索引（如 `pipeline-0`）
- `ifModify`：Pipeline 或 Stage 级，仅匹配路径有变更时才触发
- `cnb:resolve` / `cnb:await`：模块构建完成后发信号，部署流水线等待所有模块就绪

**模板 + 批量映射**：定义构建模板用 `${CNB_PIPELINE_KEY}` 动态引用模块名，分支触发处用 key 名批量展开：

```yaml
.build-module: &build-module
  services:
    - docker
  ifModify:
    - packages/${CNB_PIPELINE_KEY}/**    # 仅该模块目录有变更时触发
  stages:
    - name: build
      script: cd packages/${CNB_PIPELINE_KEY} && docker build -t $IMAGE_TAG .
    - name: resolve
      type: cnb:resolve
      options:
        key: build-${CNB_PIPELINE_KEY}

main:
  push:
    user-service: *build-module          # CNB_PIPELINE_KEY = "user-service"
    order-service: *build-module
    gateway: *build-module
```

> 新增模块加一行 `new-module: *build-module`。需要不同步骤时，用「基础模板 + 派生模板」继承
> （`<<: *build-base`，见本册「复用机制」）。

**部署编排**：用 `cnb:await` 等待所有模块构建就绪后再统一部署：

```yaml
.await-module: &await-module
  type: cnb:await
  options:
    key: build-$CNB_BUILD_JOB_NAME   # YAML 段内只替换 $VAR，options 在支持列表里

main:
  push:
    deploy:
      lock: { key: deploy-dev, wait: true, cancel-in-wait: true }
      stages:
        - name: await all modules
          jobs:
            frontend: *await-module          # 等待前端模块构建完成，key 与那边的 resolve 一致
            backend: *await-module
        - name: deploy
          script: ./deploy.sh
```

**PR 检查按需等待**：各模块独立检查并 `resolve`，汇总流水线只 `await` 有变更的模块——
`cnb:await` 的 `ifModify` 用锚点引用对应模块的路径规则：

```yaml
"**":
  pull_request:
    golang-lint:
      ifModify: &go-files
        - "**/*.go"
      stages:
        - name: lint
          script: golangci-lint run ./...
        - name: resolve
          type: cnb:resolve
          options: { key: golang-check }

    summary:
      stages:
        - name: await golang
          type: cnb:await
          ifModify: *go-files               # 仅 Go 文件有变更时才等待
          options: { key: golang-check }
        - name: notify
          image: tencentcom/wecom-message
          settings: { msgType: markdown, content: "PR 检查通过" }
```

**跨仓库公共模板**：多个业务仓库共享同一套构建部署流程时，把通用流程封装到公共模板仓库，
业务仓库只声明变量。模板与业务分离、密钥集中管理、`$CNB_PIPELINE_KEY` 动态加载不同变量文件，
一个仓库可跑多条流水线：

```yaml
# 模板仓库 build-deploy.yml — 通过变量注入业务差异
.build-and-deploy:
  services:
    - docker
  imports:
    - https://cnb.cool/<org>/<secret-repo>/-/blob/main/secret.yml   # 凭证、kubeconfig
    - .cnb/workload_env.$CNB_PIPELINE_KEY.yml                      # 按流水线 key 动态匹配
  stages:
    - name: build image
      script: |
        docker build -t ${IMAGE}:${CNB_COMMIT_SHORT} .
        docker push ${IMAGE}:${CNB_COMMIT_SHORT}
    - name: deploy
      image: bitnami/kubectl
      script: kubectl set image ${WORKLOAD_TYPE}/${NAME} ${CONTAINER}=${IMAGE}:${CNB_COMMIT_SHORT} -n ${NS}

# 业务仓库 .cnb.yml — 跨文件引用用 !reference（锚点跨文件失效）
include:
  - https://cnb.cool/<org>/template/build-deploy/-/blob/main/build-deploy.yml
main:
  push:
    service-a: !reference [.build-and-deploy]   # CNB_PIPELINE_KEY = "service-a"
```

---

## 常见配置模式

### 用 `cnb:await` / `cnb:resolve` 编排多 Pipeline

```yaml
main:
  push:
    build-frontend:
      stages:
        - name: build
          script: npm run build
        - name: resolve
          type: cnb:resolve
          options: { key: frontend-ready }
    deploy:
      stages:
        - name: await frontend
          type: cnb:await
          options: { key: frontend-ready }
        - name: deploy
          script: ./deploy.sh
```

### Stage 级 `imports` 按需引用密钥

把密钥引用下沉到需要它的 Stage，遵循最小权限原则：

```yaml
- name: build-and-push
  stages:
    - name: build
      script: npm run build
    - name: docker login
      imports:
        - https://cnb.cool/<org>/<secret-repo>/-/blob/main/registry-credentials.yml
      script: docker login -u "$REGISTRY_USER" -p "$REGISTRY_TOKEN" mirrors.example.com
    - name: docker push
      script: docker push mirrors.example.com/my-app:$CNB_COMMIT_SHORT
```

### 部署防堆积：`lock` + `cancel-in-wait`

```yaml
main:
  push:
    - name: deploy-dev
      lock:
        key: deploy-dev
        wait: true              # 排队等待（不设则直接失败）
        cancel-in-wait: true    # 取消排队中的同 key 流水线，只保留最新
      stages:
        - name: deploy
          script: ./deploy.sh
```

> `cancel-in-progress` 取消正在执行的；`cancel-in-wait` 取消排队等待中的。部署场景通常两者都设。

### 用 Dockerfile 预装系统依赖

系统依赖交给 Dockerfile 预装，不在脚本里写 `apt install`/`yum install`；用 `docker.build` 指向 Dockerfile，
镜像自动缓存，Dockerfile 或依赖文件变化时才重建。

```yaml
# ✅ 推荐：通过 image/Dockerfile 预装
main:
  push:
    - docker:
        build: image/Dockerfile
      stages:
        - name: build
          script: python3 build.py
```

### 给 Pipeline / Stage 取有意义的名称

名称直接在构建界面显示，用「动词+名词」：`install-deps`、`run-unit-tests`、`deploy-to-staging`。
不写 `step1`、`build2` 这类无信息量的名字。

### 多架构镜像（amd64 + arm64）

用 `runner.tags` 指定不同架构的构建节点并发构建，配合 `cnb:resolve`/`cnb:await` 编排，
最后用 manifest 插件合并：

```yaml
.build-by-arch: &build-by-arch
  - name: docker build & push
    script:
      - docker build -t $IMAGE:$VERSION-linux-$BUILD_ARCH .
      - docker push $IMAGE:$VERSION-linux-$BUILD_ARCH
  - name: resolve
    type: cnb:resolve
    options: { key: build-$BUILD_ARCH }

main:
  push:
    - name: build-amd64
      runner: { tags: [cnb:arch:amd64] }
      services: [docker]
      env: { BUILD_ARCH: amd64 }
      stages: [*build-by-arch]
    - name: build-arm64
      runner: { tags: [cnb:arch:arm64:v8] }
      services: [docker]
      env: { BUILD_ARCH: arm64 }
      stages: [*build-by-arch]
    - name: combine-arch
      services: [docker]
      stages:
        - name: await amd64
          type: cnb:await
          options: { key: build-amd64 }
        - name: await arm64
          type: cnb:await
          options: { key: build-arm64 }
        - name: manifest
          image: cnbcool/manifest
          settings:
            target: $IMAGE:$VERSION
            template: $IMAGE:$VERSION-OS-ARCH
            platforms: [linux/amd64, linux/arm64]
```

### 端到端示例：Node.js CI/CD

覆盖推送测试、PR 检查、Tag 发版三种场景：

```yaml
.node-env: &node-env
  docker:
    image: node:20
    volumes: [node_modules]

main:
  push:
    - name: test-and-build
      <<: *node-env
      ifModify: [src/**, package.json]
      stages:
        - name: install
          script: npm ci
        - name: test
          script: npm test
      endStages:
        - name: notify
          script: echo "Build $CNB_BUILD_ID completed"

"**":
  pull_request:
    - name: pr-check
      <<: *node-env
      stages:
        - name: test-with-coverage
          script: npm test -- --coverage
        - name: coverage-report         # 仅 PR 事件下有增量覆盖率
          type: testing:coverage
          options: { pattern: coverage/lcov.info, lines: 80, diffLines: 90 }

"$":
  tag_push:
    - name: release
      docker: { build: ./Dockerfile }
      services: [docker]
      stages:
        - name: build-image
          script: |
            # tag_push 事件下 CNB_BRANCH 是 Tag 名；换成 push 事件时它就是分支名，标签会随事件漂移
            docker build -t $CNB_DOCKER_REGISTRY/$CNB_REPO_SLUG:$CNB_BRANCH .
            docker push $CNB_DOCKER_REGISTRY/$CNB_REPO_SLUG:$CNB_BRANCH
        - name: create-release
          type: git:release
          options: { descriptionFromFile: CHANGELOG.md }
```
