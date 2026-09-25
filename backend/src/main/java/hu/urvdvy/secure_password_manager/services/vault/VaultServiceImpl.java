package hu.urvdvy.secure_password_manager.services.vault;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Stream;

import org.springframework.data.domain.Limit;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

import hu.urvdvy.secure_password_manager.dtos.vault.VaultItemResponse;
import hu.urvdvy.secure_password_manager.dtos.vault.VaultResponse;
import hu.urvdvy.secure_password_manager.dtos.vault.VaultSyncResponse;
import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.entities.VaultEvent;
import hu.urvdvy.secure_password_manager.entities.VaultItem;
import hu.urvdvy.secure_password_manager.exceptions.ApiException;
import hu.urvdvy.secure_password_manager.helpers.AuthenticatedAccountResolver;
import hu.urvdvy.secure_password_manager.repositories.VaultEventRepository;
import hu.urvdvy.secure_password_manager.repositories.VaultItemRepository;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;
import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class VaultServiceImpl implements VaultService {

    private final VaultItemRepository vaultItemRepository;
    private final VaultEventRepository vaultEventRepository;
    private final AuthenticatedAccountResolver authenticatedAccountResolver;
    private final LocalizationService ls;

    @Override
    @Transactional(isolation = Isolation.REPEATABLE_READ)
    public VaultResponse fetch() {
        Account account = authenticatedAccountResolver.require();

        List<VaultItem> items = vaultItemRepository.findAllByAccount(account);
        VaultEvent head = vaultEventRepository.findFirstByAccountOrderByVersionDesc(account)
                .orElse(null);

        return new VaultResponse(
                items.stream()
                        .map(item -> toResponse(item))
                        .toList(),
                head == null ? null : head.getId());
    }

    @Override
    @Transactional(isolation = Isolation.REPEATABLE_READ)
    public VaultSyncResponse sync(UUID lastEventId) {
        Account account = authenticatedAccountResolver.require();

        if (lastEventId == null) {
            VaultEvent head = vaultEventRepository.findFirstByAccountOrderByVersionDesc(account)
                    .orElse(null);
            if (head == null) {
                return new VaultSyncResponse(List.of(), List.of(), List.of(), null, true);
            }
            return new VaultSyncResponse(
                    vaultItemRepository.findAllByAccount(account).stream()
                            .map(this::toResponse)
                            .toList(),
                    List.of(),
                    List.of(),
                    head.getId(),
                    true);
        }

        VaultEvent lastEvent = vaultEventRepository
                .findByAccountAndId(account, lastEventId)
                .orElseThrow(() -> new ApiException(
                        HttpStatus.NOT_FOUND, ls.t("error.vault.event.notFound")));

        VaultEvent head = vaultEventRepository.findFirstByAccountOrderByVersionDesc(account)
                .orElseThrow(() -> new ApiException(
                        HttpStatus.INTERNAL_SERVER_ERROR, ls.t("error.unexpected")));

        UUID latestEventId;
        boolean fullSync = head.getVersion() - lastEvent.getVersion() <= MAX_EVENTS_BEHIND_BEFORE_FULL_SYNC;

        Map<UUID, VaultEvent> created = new LinkedHashMap<>();
        Map<UUID, VaultEvent> replaced = new LinkedHashMap<>();
        Map<UUID, VaultEvent> deleted = new LinkedHashMap<>();
        {
            List<VaultEvent> events = vaultEventRepository
                    .findAllByAccountAndVersionGreaterThanOrderByVersionAsc(
                            account,
                            lastEvent.getVersion(),
                            Limit.of(MAX_EVENTS_BEHIND_BEFORE_FULL_SYNC));
            for (VaultEvent event : events) {
                switch (event.getAction()) {
                    case CREATED -> {
                        created.put(event.getVaultItemId(), event);
                    }
                    case REPLACED -> {
                        if (!created.containsKey(event.getVaultItemId())) {
                            replaced.put(event.getVaultItemId(), event);
                        }
                    }
                    case DELETED -> {
                        if (created.containsKey(event.getVaultItemId())) {
                            created.remove(event.getVaultItemId());
                        } else {
                            replaced.remove(event.getVaultItemId());
                            deleted.put(event.getVaultItemId(), event);
                        }
                    }
                }
            }

            latestEventId = events.isEmpty() ? lastEvent.getId() : events.get(events.size() - 1).getId();
        }

        Map<UUID, VaultItem> items = new LinkedHashMap<>();
        for (VaultItem item : vaultItemRepository.findAllByAccountAndIdIn(account,
                Stream.concat(created.keySet().stream(), replaced.keySet().stream())
                        .toList())) {
            items.put(item.getId(), item);
        }

        return new VaultSyncResponse(
                created.values().stream()
                        .map(event -> toResponse(items.get(event.getVaultItemId())))
                        .toList(),
                replaced.values().stream()
                        .map(event -> toResponse(items.get(event.getVaultItemId())))
                        .toList(),
                deleted.keySet().stream().toList(),
                latestEventId,
                fullSync);
    }

    @Override
    @Transactional
    public VaultItemResponse create(UUID itemId, String data) {
        Account account = authenticatedAccountResolver.require();

        if (vaultItemRepository.existsByAccountAndId(account, itemId)) {
            throw new ApiException(
                    HttpStatus.CONFLICT, ls.t("error.vault.item.alreadyExists"));
        }

        VaultItem item = vaultItemRepository.saveAndFlush(VaultItem.builder()
                .id(itemId)
                .account(account)
                .data(data)
                .build());

        addEvent(item.getAccount(), item.getId(), VaultEventAction.CREATED);

        return toResponse(item);
    }

    @Override
    @Transactional
    public VaultItemResponse replace(UUID itemId, String data, UUID lastEventId) {
        Account account = authenticatedAccountResolver.require();

        VaultItem item = requireItem(account, itemId);
        checkClientIsUpToDate(lastEventId, account, item);

        item.setData(data);

        VaultItem savedItem = vaultItemRepository.saveAndFlush(item);
        addEvent(savedItem.getAccount(), savedItem.getId(), VaultEventAction.REPLACED);

        return toResponse(item);
    }

    @Override
    @Transactional
    public void delete(UUID itemId, UUID lastEventId) {
        Account account = authenticatedAccountResolver.require();

        VaultItem item = requireItem(account, itemId);
        checkClientIsUpToDate(lastEventId, account, item);

        UUID deletedItemId = item.getId();

        vaultItemRepository.delete(item);
        addEvent(account, deletedItemId, VaultEventAction.DELETED);
    }

    private VaultItem requireItem(Account account, UUID id) {
        return vaultItemRepository.findByAccountAndId(account, id)
                .orElseThrow(() -> new ApiException(
                        HttpStatus.NOT_FOUND, ls.t("error.vault.item.notFound")));
    }

    private void checkClientIsUpToDate(UUID lastEventId, Account account, VaultItem item) {
        VaultEvent lastEvent = vaultEventRepository
                .findByAccountAndId(account, lastEventId)
                .orElseThrow(() -> new ApiException(
                        HttpStatus.NOT_FOUND, ls.t("error.vault.event.notFound")));

        VaultEvent latestEventByItem = vaultEventRepository
                .findFirstByAccountAndVaultItemIdOrderByVersionDesc(account, item.getId())
                .orElseThrow(() -> new ApiException(
                        HttpStatus.INTERNAL_SERVER_ERROR, ls.t("error.unexpected")));

        if (lastEvent.getVersion() < latestEventByItem.getVersion()) {
            throw new ApiException(
                    HttpStatus.CONFLICT, ls.t("error.vault.item.eventConflict"));
        }
    }

    private VaultEvent addEvent(Account account, UUID itemId, VaultEventAction action) {
        VaultEvent head = vaultEventRepository.findFirstByAccountOrderByVersionDesc(account)
                .orElse(null);

        long nextVersion = head == null ? 0L : head.getVersion() + 1L;

        return vaultEventRepository.saveAndFlush(VaultEvent.builder()
                .account(account)
                .vaultItemId(itemId)
                .action(action)
                .version(nextVersion)
                .build());
    }

    private VaultItemResponse toResponse(VaultItem item) {
        return item == null ? null
                : new VaultItemResponse(
                        item.getId(),
                        item.getData(),
                        item.getCreatedAt(),
                        item.getUpdatedAt());
    }
}
