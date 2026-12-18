"""The keypair a scripted-collection bundle is encrypted to.

One keypair per deployment, generated here. Its PUBLIC half is baked into each generated
collection script; its PRIVATE half never leaves this database, and is what the ingest uses to
open a bundle the customer sends back.

WHY THE PRIVATE KEY IS STORED IN THE CLEAR. It sits in the same database as every configuration
it would decrypt - rules, addresses, administrators, authentication profiles, all of it already
normalized into rows. Encrypting the key at rest with a secret kept beside it protects nothing,
and a passphrase an operator types would have to be typed again on every ingest. So the honest
statement is this: THIS KEY IS EXACTLY AS PROTECTED AS THE DATABASE FILE. Whoever can read one
can read the other, and the database is the thing to protect.

WHY KEYS ARE KEPT RATHER THAN REPLACED. A bundle names the key it was encrypted to. A customer
who runs a script generated in March and sends the archive in June must still be readable, so
generating a new key RETIRES the old one rather than deleting it: new scripts carry the new key,
old bundles still open. A key is removed only when an operator deletes it, which makes every
bundle encrypted to it permanently unreadable.
"""

from __future__ import annotations

import secrets

from django.db import models


class CollectionKey(models.Model):
    """An RSA keypair for encrypting scripted-collection bundles."""

    #: Named in the generated script and echoed in every envelope header, so a bundle that
    #: cannot be opened can still say WHICH key it wants. Random rather than sequential: it
    #: travels to a customer, and a counter would tell them how many engagements there have been.
    key_id = models.CharField(max_length=32, unique=True, editable=False)

    #: PKCS8 PEM. See the module docstring on why this is not encrypted at rest.
    private_key_pem = models.TextField(editable=False)

    #: The public half in the form .NET Framework can import - `RSAParameters` takes raw bytes,
    #: and `ImportSubjectPublicKeyInfo` does not exist there to take a PEM.
    public_modulus_b64 = models.TextField(editable=False)
    public_exponent_b64 = models.CharField(max_length=32, editable=False)

    #: Free text naming what this key was generated for. Not a client foreign key: a key outlives
    #: an engagement and may cover several.
    label = models.CharField(max_length=200, blank=True)

    created_at = models.DateTimeField(auto_now_add=True)
    #: Set when a newer key supersedes this one. A retired key still OPENS bundles; it is only no
    #: longer put into newly generated scripts.
    retired_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at", "-id"]
        verbose_name = "collection key"

    def __str__(self) -> str:
        state = "retired" if self.retired_at else "active"
        return f"Collection key {self.key_id} ({state})"

    @property
    def is_active(self) -> bool:
        return self.retired_at is None

    @property
    def script_literal(self) -> str:
        """The single line substituted into a generated script as its public key."""
        from optivedge_integrations.integrations.scripted_collection.envelope import (
            public_key_literal)

        return public_key_literal(
            self.key_id, self.public_modulus_b64, self.public_exponent_b64)

    @classmethod
    def active(cls) -> "CollectionKey | None":
        """The key new scripts are generated against, or None if none has been generated."""
        return cls.objects.filter(retired_at__isnull=True).order_by("-created_at", "-id").first()

    @classmethod
    def generate(cls, label: str = "") -> "CollectionKey":
        """Create a keypair and retire whatever was active.

        Retiring inside the same transaction as the create is what keeps `active()` single
        valued; two active keys would make which one a script carries depend on ordering.
        """
        from django.db import transaction
        from django.utils import timezone

        from optivedge_integrations.integrations.scripted_collection.envelope import (
            generate_keypair)

        pem, modulus, exponent = generate_keypair()
        with transaction.atomic():
            cls.objects.filter(retired_at__isnull=True).update(retired_at=timezone.now())
            return cls.objects.create(
                key_id=secrets.token_hex(6),
                private_key_pem=pem.decode("ascii"),
                public_modulus_b64=modulus,
                public_exponent_b64=exponent,
                label=(label or "").strip()[:200],
            )
