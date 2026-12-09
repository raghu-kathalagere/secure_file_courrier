from flask_wtf import FlaskForm
from flask_wtf.file import FileField, FileRequired
from wtforms import IntegerField, SelectField, SelectMultipleField, SubmitField
from wtforms.validators import DataRequired, NumberRange, Optional


class UploadFileForm(FlaskForm):
    file = FileField("File", validators=[FileRequired(message="Please choose a file.")])

    recipients = SelectMultipleField(
        "Authorized Recipients",
        coerce=int,
    )

    expires_in_hours = SelectField(
        "Link Expiration (Optional)",
        choices=[
            ("", "Never expires"),
            ("1", "1 hour"),
            ("24", "24 hours"),
            ("168", "7 days"),
            ("720", "30 days"),
        ],
        default="",
    )

    max_downloads = IntegerField(
        "Max Downloads (Optional)",
        validators=[
            Optional(),
            NumberRange(min=1, max=1000, message="Must be between 1 and 1000."),
        ],
    )

    submit = SubmitField("Upload Encrypted File")


class ShareRecipientForm(FlaskForm):
    recipient_id = SelectField(
        "Add Teammate",
        coerce=int,
        validators=[DataRequired()],
    )
    submit = SubmitField("Grant Access")
