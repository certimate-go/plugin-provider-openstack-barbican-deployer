# OpenStack Barbican deployer

Create OpenStack Barbican access with the Keystone v3 URL and either an application credential or a password and project scope. If the Keystone service catalog advertises multiple regions, select the region where Barbican should store the certificate.

The plugin stores the leaf certificate, its chain and its private key in a single passwordless PKCS#12 bundle, as an opaque Barbican secret. By default it names the secret after the certificate's primary name with a trailing dot, matching the acme.sh hook. The deployment result contains the new secret reference.

Enable cleanup for a name dedicated to this deployment if older copies should be deleted. Cleanup runs after upload and checks exact name matches, the project's visible container references and each secret's registered consumers. Keep cleanup off for applications that keep secret references outside Barbican. Cleanup requires permission to list secrets, containers and secret consumers and to delete eligible secrets.

[Keystone Identity v3](https://docs.openstack.org/api-ref/identity/v3/) · [Barbican secrets API](https://docs.openstack.org/barbican/latest/api/reference/secrets.html) · [OpenStack Barbican artwork](https://www.openstack.org/project-mascots)
