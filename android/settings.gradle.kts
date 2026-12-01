pluginManagement {
    repositories {
        google()
        maven { url = uri("https://maven-central-asia.storage-download.googleapis.com/maven2") }
        maven { url = uri("https://maven-central.storage-download.googleapis.com/maven2") }
        maven { url = uri("https://maven.aliyun.com/repository/gradle-plugin") }
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        maven { url = uri("https://maven-central-asia.storage-download.googleapis.com/maven2") }
        maven { url = uri("https://maven-central.storage-download.googleapis.com/maven2") }
    }
}
rootProject.name = "CipherGatewayShield"
include(":app")
