package hu.urvdvy.android.secure_password_manager.api.vault

import kotlinx.serialization.Serializable
import retrofit2.Response
import retrofit2.http.Body
import retrofit2.http.GET
import retrofit2.http.HTTP
import retrofit2.http.POST
import retrofit2.http.PUT
import retrofit2.http.Path
import retrofit2.http.Query

@Serializable
data class VaultItemDto(
    val id: String,
    val data: String,
    val createdAt: String? = null,
    val updatedAt: String? = null,
)

@Serializable
data class VaultSyncResponse(
    val itemsCreated: List<VaultItemDto> = emptyList(),
    val itemsUpdated: List<VaultItemDto> = emptyList(),
    val itemsDeleted: List<String> = emptyList(),
    val latestEventId: String? = null,
    val fullSync: Boolean = true,
)

@Serializable
data class VaultItemCreateRequest(val data: String)

@Serializable
data class VaultItemReplaceRequest(val data: String, val lastEventId: String)

@Serializable
data class VaultItemDeleteRequest(val lastEventId: String)

interface VaultApi {

    @GET("api/v1/vault/sync")
    suspend fun sync(@Query("lastEventId") lastEventId: String?): Response<VaultSyncResponse>

    @POST("api/v1/vault/{itemId}")
    suspend fun create(
        @Path("itemId") itemId: String,
        @Body request: VaultItemCreateRequest
    ): Response<VaultItemDto>

    @PUT("api/v1/vault/{itemId}")
    suspend fun replace(
        @Path("itemId") itemId: String,
        @Body request: VaultItemReplaceRequest
    ): Response<VaultItemDto>

    @HTTP(method = "DELETE", path = "api/v1/vault/{itemId}", hasBody = true)
    suspend fun delete(
        @Path("itemId") itemId: String,
        @Body request: VaultItemDeleteRequest
    ): Response<Unit>
}
