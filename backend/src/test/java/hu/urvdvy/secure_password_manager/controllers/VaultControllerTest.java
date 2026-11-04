package hu.urvdvy.secure_password_manager.controllers;

import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import hu.urvdvy.secure_password_manager.dtos.exception.ApiExceptionResponse;
import hu.urvdvy.secure_password_manager.dtos.exception.ValidationExceptionResponse;
import hu.urvdvy.secure_password_manager.dtos.vault.VaultItemCreateRequest;
import hu.urvdvy.secure_password_manager.dtos.vault.VaultItemDeleteRequest;
import hu.urvdvy.secure_password_manager.dtos.vault.VaultItemReplaceRequest;
import hu.urvdvy.secure_password_manager.dtos.vault.VaultItemResponse;
import hu.urvdvy.secure_password_manager.dtos.vault.VaultResponse;
import hu.urvdvy.secure_password_manager.dtos.vault.VaultSyncResponse;
import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.entities.VaultEvent;
import hu.urvdvy.secure_password_manager.services.vault.VaultEventAction;
import hu.urvdvy.secure_password_manager.services.vault.VaultService;
import hu.urvdvy.secure_password_manager.testsupport.ApiClient;
import hu.urvdvy.secure_password_manager.testsupport.ApiTestBase;
import hu.urvdvy.secure_password_manager.testsupport.VaultSeeder;
import hu.urvdvy.secure_password_manager.validators.annotations.MaxBytes;

public class VaultControllerTest extends ApiTestBase {

    private static final String VAULT_URL = "/api/v1/vault";
    private static final String SYNC_URL = "/api/v1/vault/sync";
    private static final String LAST_EVENT_ID_PARAMETER = "lastEventId";
    private static final String ITEM_ID_PARAMETER = "itemId";

    private static final String OTHER_EMAIL = "other" + EMAIL;

    private static final String DATA = "encrypted-data";
    private static final String OTHER_DATA = "other-encrypted-data";
    private static final String NEW_DATA = "new-encrypted-data";

    private static final MaxBytes DATA_LIMIT = dataLimit();
    private static final int MAX_DATA_BYTES = Math.toIntExact(DATA_LIMIT.value() * switch (DATA_LIMIT.unit()) {
        case BYTE -> 1L;
        case KILOBYTE -> 1024L;
        case MEGABYTE -> 1024L * 1024L;
    });

    private static final String LOGIN_REQUIRED = "Login is required.";
    private static final String AUTHENTICATION_REQUIRED = "Two-factor authentication is required before this resource can be accessed.";
    private static final String ITEM_NOT_FOUND = "The vault item was not found.";
    private static final String ITEM_ALREADY_EXISTS = "A vault item with this ID already exists.";
    private static final String EVENT_CONFLICT = "The vault item has been changed since the referenced event, so the change was rejected."
            + " Synchronize the vault and try again.";
    private static final String EVENT_NOT_FOUND = "The vault event was not found.";
    private static final String DATA_TOO_LARGE = "The size of the data must be at most "
            + DATA_LIMIT.value() + " " + DATA_LIMIT.unit() + ".";

    @Autowired
    private VaultSeeder vaultSeeder;

    private Account account;
    private ApiClient client;

    private static MaxBytes dataLimit() {
        try {
            return VaultItemCreateRequest.class.getDeclaredField(VaultItemCreateRequest.Fields.data)
                    .getAnnotation(MaxBytes.class);
        } catch (NoSuchFieldException e) {
            throw new IllegalStateException(e);
        }
    }

    @BeforeEach
    public void loginToTheVault() {
        account = createAccount(EMAIL);
        client = login(EMAIL);
    }

    private static String itemUrl(UUID itemId) {
        return VAULT_URL + "/" + itemId;
    }

    private static String syncUrl(UUID lastEventId) {
        return SYNC_URL + "?" + LAST_EVENT_ID_PARAMETER + "=" + lastEventId;
    }

    private static Map<String, Object> createRequest(String data) {
        return Map.of(VaultItemCreateRequest.Fields.data, data);
    }

    private static Map<String, Object> replaceRequest(String data, UUID lastEventId) {
        return Map.of(
                VaultItemReplaceRequest.Fields.data, data,
                VaultItemReplaceRequest.Fields.lastEventId, lastEventId);
    }

    private static Map<String, Object> deleteRequest(UUID lastEventId) {
        return Map.of(VaultItemDeleteRequest.Fields.lastEventId, lastEventId);
    }

    private static String itemPath(String listField, int index, String itemField) {
        return "$." + listField + "[" + index + "]." + itemField;
    }

    private UUID seedItem(Account account, String data) {
        UUID itemId = UUID.randomUUID();
        vaultSeeder.createItem(account, itemId, data);
        return itemId;
    }

    private UUID latestEventId(Account account) {
        return vaultSeeder.latestEvent(account).orElseThrow().getId();
    }

    private String dataOf(UUID itemId) {
        return vaultSeeder.findItem(account, itemId).orElseThrow().getData();
    }

    private void assertLatestEvent(UUID itemId, VaultEventAction action, long version) {
        VaultEvent event = vaultSeeder.latestEvent(account).orElseThrow();
        assertEquals(itemId, event.getVaultItemId());
        assertEquals(action, event.getAction());
        assertEquals(version, event.getVersion());
    }

    @Nested
    public class Fetch {

        @Test
        public void returnsAnEmptyVault() throws Exception {
            client.get(VAULT_URL)
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$." + VaultResponse.Fields.items, hasSize(0)))
                    .andExpect(jsonPath("$." + VaultResponse.Fields.latestEventId, nullValue()));
        }

        @Test
        public void returnsTheItemsAndTheLatestEvent() throws Exception {
            UUID itemId = seedItem(account, DATA);
            UUID otherItemId = seedItem(account, OTHER_DATA);

            client.get(VAULT_URL)
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$." + VaultResponse.Fields.items, hasSize(2)))
                    .andExpect(jsonPath("$." + VaultResponse.Fields.items + "[*]." + VaultItemResponse.Fields.id,
                            containsInAnyOrder(itemId.toString(), otherItemId.toString())))
                    .andExpect(jsonPath("$." + VaultResponse.Fields.items + "[?(@." + VaultItemResponse.Fields.id
                            + " == '" + itemId + "')]." + VaultItemResponse.Fields.data).value(DATA))
                    .andExpect(jsonPath(itemPath(VaultResponse.Fields.items, 0, VaultItemResponse.Fields.createdAt),
                            notNullValue()))
                    .andExpect(jsonPath(itemPath(VaultResponse.Fields.items, 0, VaultItemResponse.Fields.updatedAt),
                            notNullValue()))
                    .andExpect(jsonPath("$." + VaultResponse.Fields.latestEventId)
                            .value(latestEventId(account).toString()));
        }

        @Test
        public void doesNotReturnTheItemsOfOtherAccounts() throws Exception {
            seedItem(createAccount(OTHER_EMAIL), DATA);

            client.get(VAULT_URL)
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$." + VaultResponse.Fields.items, hasSize(0)))
                    .andExpect(jsonPath("$." + VaultResponse.Fields.latestEventId, nullValue()));
        }

        @Test
        public void clientsWaitingOnTwoFactorAuthenticationCannotFetch() throws Exception {
            enableTotp(createAccount(OTHER_EMAIL));

            loginPending(OTHER_EMAIL).get(VAULT_URL)
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(AUTHENTICATION_REQUIRED));
        }

        @Test
        public void anonymousClientsCannotFetch() throws Exception {
            client().get(VAULT_URL)
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(LOGIN_REQUIRED));
        }
    }

    @Nested
    public class Sync {

        @Test
        public void returnsAFullSyncOfAnEmptyVault() throws Exception {
            client.get(SYNC_URL)
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$." + VaultSyncResponse.Fields.itemsCreated, hasSize(0)))
                    .andExpect(jsonPath("$." + VaultSyncResponse.Fields.itemsUpdated, hasSize(0)))
                    .andExpect(jsonPath("$." + VaultSyncResponse.Fields.itemsDeleted, hasSize(0)))
                    .andExpect(jsonPath("$." + VaultSyncResponse.Fields.latestEventId, nullValue()))
                    .andExpect(jsonPath("$." + VaultSyncResponse.Fields.fullSync).value(true));
        }

        @Test
        public void returnsEveryItemWithoutALastEvent() throws Exception {
            UUID itemId = seedItem(account, DATA);
            UUID otherItemId = seedItem(account, OTHER_DATA);

            client.get(SYNC_URL)
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$." + VaultSyncResponse.Fields.itemsCreated + "[*]."
                            + VaultItemResponse.Fields.id,
                            containsInAnyOrder(itemId.toString(), otherItemId.toString())))
                    .andExpect(jsonPath("$." + VaultSyncResponse.Fields.itemsUpdated, hasSize(0)))
                    .andExpect(jsonPath("$." + VaultSyncResponse.Fields.itemsDeleted, hasSize(0)))
                    .andExpect(jsonPath("$." + VaultSyncResponse.Fields.latestEventId)
                            .value(latestEventId(account).toString()))
                    .andExpect(jsonPath("$." + VaultSyncResponse.Fields.fullSync).value(true));
        }

        @Test
        public void returnsTheChangesSinceTheLastEvent() throws Exception {
            UUID replacedId = seedItem(account, DATA);
            UUID deletedId = seedItem(account, DATA);
            UUID lastEventId = latestEventId(account);

            UUID createdId = seedItem(account, DATA);
            UUID createdAndReplacedId = seedItem(account, DATA);
            vaultSeeder.replaceItem(account, createdAndReplacedId, NEW_DATA);
            vaultSeeder.replaceItem(account, replacedId, NEW_DATA);
            vaultSeeder.deleteItem(account, deletedId);
            UUID createdAndDeletedId = seedItem(account, DATA);
            vaultSeeder.deleteItem(account, createdAndDeletedId);

            client.get(syncUrl(lastEventId))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$." + VaultSyncResponse.Fields.itemsCreated + "[*]."
                            + VaultItemResponse.Fields.id,
                            containsInAnyOrder(createdId.toString(), createdAndReplacedId.toString())))
                    .andExpect(jsonPath("$." + VaultSyncResponse.Fields.itemsCreated + "[?(@."
                            + VaultItemResponse.Fields.id + " == '" + createdAndReplacedId + "')]."
                            + VaultItemResponse.Fields.data).value(NEW_DATA))
                    .andExpect(jsonPath("$." + VaultSyncResponse.Fields.itemsUpdated, hasSize(1)))
                    .andExpect(jsonPath(itemPath(VaultSyncResponse.Fields.itemsUpdated, 0, VaultItemResponse.Fields.id))
                            .value(replacedId.toString()))
                    .andExpect(
                            jsonPath(itemPath(VaultSyncResponse.Fields.itemsUpdated, 0, VaultItemResponse.Fields.data))
                                    .value(NEW_DATA))
                    .andExpect(jsonPath("$." + VaultSyncResponse.Fields.itemsDeleted, hasSize(1)))
                    .andExpect(
                            jsonPath("$." + VaultSyncResponse.Fields.itemsDeleted + "[0]").value(deletedId.toString()))
                    .andExpect(jsonPath("$." + VaultSyncResponse.Fields.latestEventId)
                            .value(latestEventId(account).toString()))
                    .andExpect(jsonPath("$." + VaultSyncResponse.Fields.fullSync).value(true));
        }

        @Test
        public void returnsAtMostOnePageOfEventsWhenFarBehind() throws Exception {
            seedItem(account, DATA);
            UUID lastEventId = latestEventId(account);
            List<VaultEvent> events = new ArrayList<>();
            for (int i = 0; i <= VaultService.MAX_EVENTS_BEHIND_BEFORE_FULL_SYNC; i++) {
                events.add(vaultSeeder.createItem(account, UUID.randomUUID(), DATA));
            }

            client.get(syncUrl(lastEventId))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$." + VaultSyncResponse.Fields.itemsCreated,
                            hasSize(VaultService.MAX_EVENTS_BEHIND_BEFORE_FULL_SYNC)))
                    .andExpect(jsonPath("$." + VaultSyncResponse.Fields.latestEventId)
                            .value(events.get(VaultService.MAX_EVENTS_BEHIND_BEFORE_FULL_SYNC - 1).getId().toString()))
                    .andExpect(jsonPath("$." + VaultSyncResponse.Fields.fullSync).value(false));
        }

        @Test
        public void returnsNothingWhenUpToDate() throws Exception {
            seedItem(account, DATA);
            UUID lastEventId = latestEventId(account);

            client.get(syncUrl(lastEventId))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$." + VaultSyncResponse.Fields.itemsCreated, hasSize(0)))
                    .andExpect(jsonPath("$." + VaultSyncResponse.Fields.itemsUpdated, hasSize(0)))
                    .andExpect(jsonPath("$." + VaultSyncResponse.Fields.itemsDeleted, hasSize(0)))
                    .andExpect(jsonPath("$." + VaultSyncResponse.Fields.latestEventId).value(lastEventId.toString()));
        }

        @Test
        public void rejectsAnUnknownLastEvent() throws Exception {
            client.get(syncUrl(UUID.randomUUID()))
                    .andExpect(status().isNotFound())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(EVENT_NOT_FOUND));
        }

        @Test
        public void rejectsTheLastEventOfAnotherAccount() throws Exception {
            Account otherAccount = createAccount(OTHER_EMAIL);
            seedItem(otherAccount, DATA);

            client.get(syncUrl(latestEventId(otherAccount)))
                    .andExpect(status().isNotFound())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(EVENT_NOT_FOUND));
        }

        @Test
        public void validatesTheRequest() throws Exception {
            client.get(SYNC_URL + "?" + LAST_EVENT_ID_PARAMETER + "=wrong-uuid")
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ValidationExceptionResponse.Fields.errors + "."
                            + LAST_EVENT_ID_PARAMETER, notNullValue()));
        }

        @Test
        public void clientsWaitingOnTwoFactorAuthenticationCannotSync() throws Exception {
            enableTotp(createAccount(OTHER_EMAIL));

            loginPending(OTHER_EMAIL).get(SYNC_URL)
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(AUTHENTICATION_REQUIRED));
        }

        @Test
        public void anonymousClientsCannotSync() throws Exception {
            client().get(SYNC_URL)
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(LOGIN_REQUIRED));
        }
    }

    @Nested
    public class Create {

        @Test
        public void createsTheItemAndItsEvent() throws Exception {
            UUID itemId = UUID.randomUUID();

            client.post(itemUrl(itemId), createRequest(DATA))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$." + VaultItemResponse.Fields.id).value(itemId.toString()))
                    .andExpect(jsonPath("$." + VaultItemResponse.Fields.data).value(DATA))
                    .andExpect(jsonPath("$." + VaultItemResponse.Fields.createdAt, notNullValue()))
                    .andExpect(jsonPath("$." + VaultItemResponse.Fields.updatedAt, notNullValue()));

            assertEquals(DATA, dataOf(itemId));
            assertLatestEvent(itemId, VaultEventAction.CREATED, 0);
        }

        @Test
        public void continuesTheVersionsOfTheEvents() throws Exception {
            UUID itemId = seedItem(account, DATA);
            UUID newItemId = UUID.randomUUID();

            assertLatestEvent(itemId, VaultEventAction.CREATED, 0);

            client.post(itemUrl(newItemId), createRequest(DATA)).andExpect(status().isOk());

            assertLatestEvent(newItemId, VaultEventAction.CREATED, 1);
        }

        @Test
        public void acceptsDataOfTheMaximumSize() throws Exception {
            UUID itemId = UUID.randomUUID();

            client.post(itemUrl(itemId), createRequest("a".repeat(MAX_DATA_BYTES))).andExpect(status().isOk());

            assertEquals(MAX_DATA_BYTES, dataOf(itemId).length());
        }

        @Test
        public void rejectsAnExistingItemId() throws Exception {
            UUID itemId = seedItem(account, DATA);

            client.post(itemUrl(itemId), createRequest(NEW_DATA))
                    .andExpect(status().isConflict())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(ITEM_ALREADY_EXISTS));

            assertEquals(DATA, dataOf(itemId));
            assertLatestEvent(itemId, VaultEventAction.CREATED, 0);
        }

        @Test
        public void anItemIdOfAnotherAccountCanBeUsed() throws Exception {
            Account otherAccount = createAccount(OTHER_EMAIL);
            UUID itemId = seedItem(otherAccount, OTHER_DATA);

            client.post(itemUrl(itemId), createRequest(DATA)).andExpect(status().isOk());

            assertEquals(DATA, dataOf(itemId));
            assertEquals(OTHER_DATA, vaultSeeder.findItem(otherAccount, itemId).orElseThrow().getData());
        }

        @Test
        public void validatesTheRequest() throws Exception {
            client.post(itemUrl(UUID.randomUUID()), Map.of())
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ValidationExceptionResponse.Fields.errors + "."
                            + VaultItemCreateRequest.Fields.data, notNullValue()));

            client.post(itemUrl(UUID.randomUUID()), createRequest("   "))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ValidationExceptionResponse.Fields.errors + "."
                            + VaultItemCreateRequest.Fields.data, notNullValue()));

            client.post(itemUrl(UUID.randomUUID()), createRequest("a".repeat(MAX_DATA_BYTES + 1)))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ValidationExceptionResponse.Fields.errors + "."
                            + VaultItemCreateRequest.Fields.data, notNullValue()));

            client.post(VAULT_URL + "/wrong-uuid", createRequest(DATA))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ValidationExceptionResponse.Fields.errors + "." + ITEM_ID_PARAMETER,
                            notNullValue()));

            assertTrue(vaultSeeder.itemsOf(account).isEmpty());
        }

        @Test
        public void clientsWaitingOnTwoFactorAuthenticationCannotCreate() throws Exception {
            Account otherAccount = createAccount(OTHER_EMAIL);
            enableTotp(otherAccount);

            loginPending(OTHER_EMAIL).post(itemUrl(UUID.randomUUID()), createRequest(DATA))
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(AUTHENTICATION_REQUIRED));

            assertTrue(vaultSeeder.itemsOf(otherAccount).isEmpty());
        }

        @Test
        public void anonymousClientsCannotCreate() throws Exception {
            client().post(itemUrl(UUID.randomUUID()), createRequest(DATA))
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(LOGIN_REQUIRED));
        }
    }

    @Nested
    public class Replace {

        @Test
        public void replacesTheDataAndAddsAnEvent() throws Exception {
            UUID itemId = seedItem(account, DATA);

            client.put(itemUrl(itemId), replaceRequest(NEW_DATA, latestEventId(account)))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$." + VaultItemResponse.Fields.id).value(itemId.toString()))
                    .andExpect(jsonPath("$." + VaultItemResponse.Fields.data).value(NEW_DATA));

            assertEquals(NEW_DATA, dataOf(itemId));
            assertLatestEvent(itemId, VaultEventAction.REPLACED, 1);
        }

        @Test
        public void acceptsAnOlderEventThatIsNotAboutTheItem() throws Exception {
            UUID itemId = seedItem(account, DATA);
            UUID lastEventId = latestEventId(account);
            seedItem(account, OTHER_DATA);

            client.put(itemUrl(itemId), replaceRequest(NEW_DATA, lastEventId)).andExpect(status().isOk());

            assertEquals(NEW_DATA, dataOf(itemId));
        }

        @Test
        public void rejectsAChangeBasedOnAnOutdatedItem() throws Exception {
            UUID itemId = seedItem(account, DATA);
            UUID staleEventId = latestEventId(account);
            vaultSeeder.replaceItem(account, itemId, OTHER_DATA);

            client.put(itemUrl(itemId), replaceRequest(NEW_DATA, staleEventId))
                    .andExpect(status().isConflict())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(EVENT_CONFLICT));

            assertEquals(OTHER_DATA, dataOf(itemId));
            assertLatestEvent(itemId, VaultEventAction.REPLACED, 1);
        }

        @Test
        public void rejectsAnUnknownItem() throws Exception {
            seedItem(account, DATA);

            client.put(itemUrl(UUID.randomUUID()), replaceRequest(NEW_DATA, latestEventId(account)))
                    .andExpect(status().isNotFound())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(ITEM_NOT_FOUND));
        }

        @Test
        public void rejectsTheItemOfAnotherAccount() throws Exception {
            Account otherAccount = createAccount(OTHER_EMAIL);
            UUID itemId = seedItem(otherAccount, OTHER_DATA);
            seedItem(account, DATA);

            client.put(itemUrl(itemId), replaceRequest(NEW_DATA, latestEventId(account)))
                    .andExpect(status().isNotFound())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(ITEM_NOT_FOUND));

            assertEquals(OTHER_DATA, vaultSeeder.findItem(otherAccount, itemId).orElseThrow().getData());
        }

        @Test
        public void rejectsAnUnknownLastEvent() throws Exception {
            UUID itemId = seedItem(account, DATA);

            client.put(itemUrl(itemId), replaceRequest(NEW_DATA, UUID.randomUUID()))
                    .andExpect(status().isNotFound())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(EVENT_NOT_FOUND));

            assertEquals(DATA, dataOf(itemId));
        }

        @Test
        public void validatesTheRequest() throws Exception {
            UUID itemId = seedItem(account, DATA);

            client.put(itemUrl(itemId), Map.of())
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ValidationExceptionResponse.Fields.errors + "."
                            + VaultItemReplaceRequest.Fields.data, notNullValue()))
                    .andExpect(jsonPath("$." + ValidationExceptionResponse.Fields.errors + "."
                            + VaultItemReplaceRequest.Fields.lastEventId, notNullValue()));

            client.put(itemUrl(itemId), replaceRequest("a".repeat(MAX_DATA_BYTES + 1), latestEventId(account)))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ValidationExceptionResponse.Fields.errors + "."
                            + VaultItemReplaceRequest.Fields.data).value(DATA_TOO_LARGE));

            assertEquals(DATA, dataOf(itemId));
        }

        @Test
        public void clientsWaitingOnTwoFactorAuthenticationCannotReplace() throws Exception {
            Account otherAccount = createAccount(OTHER_EMAIL);
            enableTotp(otherAccount);
            UUID itemId = seedItem(otherAccount, OTHER_DATA);

            loginPending(OTHER_EMAIL).put(itemUrl(itemId), replaceRequest(NEW_DATA, latestEventId(otherAccount)))
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(AUTHENTICATION_REQUIRED));

            assertEquals(OTHER_DATA, vaultSeeder.findItem(otherAccount, itemId).orElseThrow().getData());
        }

        @Test
        public void anonymousClientsCannotReplace() throws Exception {
            client().put(itemUrl(UUID.randomUUID()), replaceRequest(NEW_DATA, UUID.randomUUID()))
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(LOGIN_REQUIRED));
        }
    }

    @Nested
    public class Delete {

        @Test
        public void deletesTheItemAndAddsAnEvent() throws Exception {
            UUID itemId = seedItem(account, DATA);

            client.delete(itemUrl(itemId), deleteRequest(latestEventId(account)))
                    .andExpect(status().isNoContent());

            assertFalse(vaultSeeder.findItem(account, itemId).isPresent());
            assertLatestEvent(itemId, VaultEventAction.DELETED, 1);
        }

        @Test
        public void rejectsADeletionBasedOnAnOutdatedItem() throws Exception {
            UUID itemId = seedItem(account, DATA);
            UUID staleEventId = latestEventId(account);
            vaultSeeder.replaceItem(account, itemId, OTHER_DATA);

            client.delete(itemUrl(itemId), deleteRequest(staleEventId))
                    .andExpect(status().isConflict())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(EVENT_CONFLICT));

            assertTrue(vaultSeeder.findItem(account, itemId).isPresent());
        }

        @Test
        public void rejectsAnUnknownItem() throws Exception {
            seedItem(account, DATA);

            client.delete(itemUrl(UUID.randomUUID()), deleteRequest(latestEventId(account)))
                    .andExpect(status().isNotFound())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(ITEM_NOT_FOUND));
        }

        @Test
        public void rejectsAnAlreadyDeletedItem() throws Exception {
            UUID itemId = seedItem(account, DATA);
            vaultSeeder.deleteItem(account, itemId);

            client.delete(itemUrl(itemId), deleteRequest(latestEventId(account)))
                    .andExpect(status().isNotFound())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(ITEM_NOT_FOUND));
        }

        @Test
        public void rejectsTheItemOfAnotherAccount() throws Exception {
            Account otherAccount = createAccount(OTHER_EMAIL);
            UUID itemId = seedItem(otherAccount, OTHER_DATA);
            seedItem(account, DATA);

            client.delete(itemUrl(itemId), deleteRequest(latestEventId(account)))
                    .andExpect(status().isNotFound())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(ITEM_NOT_FOUND));

            assertTrue(vaultSeeder.findItem(otherAccount, itemId).isPresent());
        }

        @Test
        public void rejectsAnUnknownLastEvent() throws Exception {
            UUID itemId = seedItem(account, DATA);

            client.delete(itemUrl(itemId), deleteRequest(UUID.randomUUID()))
                    .andExpect(status().isNotFound())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(EVENT_NOT_FOUND));

            assertTrue(vaultSeeder.findItem(account, itemId).isPresent());
        }

        @Test
        public void validatesTheRequest() throws Exception {
            UUID itemId = seedItem(account, DATA);

            client.delete(itemUrl(itemId), Map.of())
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ValidationExceptionResponse.Fields.errors + "."
                            + VaultItemDeleteRequest.Fields.lastEventId, notNullValue()));

            assertTrue(vaultSeeder.findItem(account, itemId).isPresent());
        }

        @Test
        public void clientsWaitingOnTwoFactorAuthenticationCannotDelete() throws Exception {
            Account otherAccount = createAccount(OTHER_EMAIL);
            enableTotp(otherAccount);
            UUID itemId = seedItem(otherAccount, OTHER_DATA);

            loginPending(OTHER_EMAIL).delete(itemUrl(itemId), deleteRequest(latestEventId(otherAccount)))
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(AUTHENTICATION_REQUIRED));

            assertTrue(vaultSeeder.findItem(otherAccount, itemId).isPresent());
        }

        @Test
        public void anonymousClientsCannotDelete() throws Exception {
            client().delete(itemUrl(UUID.randomUUID()), deleteRequest(UUID.randomUUID()))
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(LOGIN_REQUIRED));
        }
    }
}
