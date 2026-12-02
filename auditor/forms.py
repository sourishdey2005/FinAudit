from django import forms


class MultipleFileInput(forms.ClearableFileInput):
    allow_multiple_selected = True


class MultipleFileField(forms.FileField):
    def __init__(self, *args, **kwargs):
        kwargs.setdefault("widget", MultipleFileInput())
        super().__init__(*args, **kwargs)

    def clean(self, data, initial=None):
        single_file_clean = super().clean
        if isinstance(data, (list, tuple)):
            return [single_file_clean(d, initial) for d in data]
        return [single_file_clean(data, initial)]


class BatchAuditUploadForm(forms.Form):
    title = forms.CharField(
        max_length=255,
        widget=forms.TextInput(attrs={"placeholder": "Q4 Vendor Reconciliation — Batch 01", "class": "field-input"}),
    )
    ledger_csv = forms.FileField(
        help_text="Upload General Ledger CSV (columns: invoice_number, vendor_gstin, total_amount)",
        widget=forms.ClearableFileInput(attrs={"accept": ".csv", "class": "field-input"}),
    )
    documents = MultipleFileField(
        help_text="Upload one or more PDF invoices / scanned balance sheets",
        widget=MultipleFileInput(attrs={"accept": ".pdf", "class": "field-input"}),
    )