package nl.wouterh.keycloak.trusteddevice.credential;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedList;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import org.keycloak.common.util.Time;
import org.keycloak.credential.CredentialMetadata;
import org.keycloak.credential.CredentialModel;
import org.keycloak.credential.CredentialProvider;
import org.keycloak.credential.CredentialTypeMetadata;
import org.keycloak.credential.CredentialTypeMetadataContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.AuthenticationSessionModel;

public class TrustedDeviceCredentialProvider implements
    CredentialProvider<TrustedDeviceCredentialModel> {

  private static final String LAST_USED_AUTH_NOTE = "trusted-device-last-used-updated";
  private static final long LAST_USED_UPDATE_INTERVAL_SECONDS = 60L;

  private KeycloakSession session;
  private final Set<String> touchedCredentialIds = new HashSet<>();
  private static final DateTimeFormatter formatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")
            .withZone(ZoneId.systemDefault());

  public TrustedDeviceCredentialProvider(KeycloakSession session) {
    this.session = session;
  }

  @Override
  public String getType() {
    return TrustedDeviceCredentialModel.TYPE_TWOFACTOR;
  }

  public List<TrustedDeviceCredentialModel> removeExpiredCredentials(RealmModel realm,
      UserModel user) {
    // Remove all other expired credentials
    List<TrustedDeviceCredentialModel> credentials = user.credentialManager()
        .getStoredCredentialsByTypeStream(TrustedDeviceCredentialModel.TYPE_TWOFACTOR)
        .map(TrustedDeviceCredentialModel::createFromCredentialModel)
        .collect(Collectors.toList());

    long now = Time.currentTime();
    Iterator<TrustedDeviceCredentialModel> it = credentials.iterator();
    while (it.hasNext()) {
      TrustedDeviceCredentialModel credential = it.next();
      if (credential.getExpireTime() != null && credential.getExpireTime() < now) {
        deleteCredential(realm, user, credential.getId());
        it.remove();
      }
    }

    return credentials;
  }

  public TrustedDeviceCredentialModel getActiveCredentialById(RealmModel realm, UserModel user,
      String id) {
    CredentialModel stored = user.credentialManager().getStoredCredentialById(id);
    if (stored == null || !TrustedDeviceCredentialModel.TYPE_TWOFACTOR.equals(stored.getType())) {
      return null;
    }

    TrustedDeviceCredentialModel credential = TrustedDeviceCredentialModel.createFromCredentialModel(stored);
    if (credential.getExpireTime() != null && credential.getExpireTime() < Time.currentTime()) {
      deleteCredential(realm, user, credential.getId());
      return null;
    }

    return credential;
  }

  public void recordLastUsed(UserModel user, TrustedDeviceCredentialModel credential) {
    if (credential == null || credential.getId() == null) {
      return;
    }

    String credentialId = credential.getId();
    if (touchedCredentialIds.contains(credentialId)) {
      return;
    }

    AuthenticationSessionModel authSession = session.getContext() != null
        ? session.getContext().getAuthenticationSession()
        : null;
    if (authSession != null && credentialId.equals(authSession.getAuthNote(LAST_USED_AUTH_NOTE))) {
      touchedCredentialIds.add(credentialId);
      return;
    }

    long now = Time.currentTime();
    if (now - credential.getLastUsedTime() >= LAST_USED_UPDATE_INTERVAL_SECONDS) {
      credential.updateLastUsed();
      user.credentialManager().updateStoredCredential(credential);
    }

    touchedCredentialIds.add(credentialId);
    if (authSession != null) {
      authSession.setAuthNote(LAST_USED_AUTH_NOTE, credentialId);
    }
  }

  @Override
  public CredentialModel createCredential(RealmModel realm, UserModel user,
      TrustedDeviceCredentialModel credentialModel) {
    if (credentialModel.getCreatedDate() == null) {
      credentialModel.setCreatedDate(Time.currentTimeMillis());
    }

    return user.credentialManager().createStoredCredential(credentialModel);
  }

  @Override
  public boolean deleteCredential(RealmModel realm, UserModel user, String credentialId) {
    return user.credentialManager().removeStoredCredentialById(credentialId);
  }

  @Override
  public TrustedDeviceCredentialModel getCredentialFromModel(CredentialModel model) {
    return TrustedDeviceCredentialModel.createFromCredentialModel(model);
  }

  @Override
  public CredentialTypeMetadata getCredentialTypeMetadata(
      CredentialTypeMetadataContext metadataContext) {
    return CredentialTypeMetadata.builder()
        .type(getType())
        .category(CredentialTypeMetadata.Category.TWO_FACTOR)
        .displayName("trusted-device-display-name")
        .helpText("trusted-device-help-text")
        .iconCssClass("kcAuthenticatorWebAuthnClass")
        .removeable(true)
        .build(session);
  }

  @Override
  public CredentialMetadata getCredentialMetadata(TrustedDeviceCredentialModel credentialModel, CredentialTypeMetadata credentialTypeMetadata) {
      CredentialMetadata credentialMetadata = new CredentialMetadata();
      List<CredentialMetadata.LocalizedMessage> properties = new LinkedList<>();

      TrustedDeviceCredentialModel deviceIdModel = TrustedDeviceCredentialModel.createFromCredentialModel(credentialModel);

      if (deviceIdModel.getExpireTime() != null) {
        properties.add(new CredentialMetadata.LocalizedMessage("expires",
            new String[] { formatter.format(Instant.ofEpochSecond(deviceIdModel.getExpireTime())) }));
      }
      properties.add(new CredentialMetadata.LocalizedMessage("lastAccessedOn",
          new String[] { formatter.format(Instant.ofEpochSecond(deviceIdModel.getLastUsedTime())) }));

      credentialMetadata.setInfoProperties(properties);

      credentialMetadata.setCredentialModel(credentialModel);
      return credentialMetadata;
  }
}
