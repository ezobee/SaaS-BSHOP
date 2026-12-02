# Social Media Automation Guide for ShopLink NG (via Zapier / Make)

This guide walks you through setting up automated posting to **Facebook Pages, Instagram Business, and X/LinkedIn** directly from Google Sheets using **Zapier** or **Make.com**.

---

## 1. The Automated Flow Architecture

```
[ Google Sheet: social_media_schedule ]
                │
                ▼ (Trigger: New or Updated Spreadsheet Row)
           [ Zapier / Make ]
                │
                ├── Filter: Only run if Status == "Ready" or Date matches today
                │
                ├── Action 1: Create Photo/Video Post on Instagram for Business
                ├── Action 2: Create Page Post on Facebook Page
                │
                ▼
       [ Update Google Sheet Row: Status = "Posted" ]
```

---

## 2. Step-by-Step Setup in Zapier

### Step A: Import the Schedule to Google Sheets
1. Open [Google Sheets](https://sheets.google.com) and create a new sheet named **ShopLink Social Media Schedule**.
2. Go to `File > Import > Upload` and select the file we generated for you:
   [social_media_schedule.csv](file:///c:/Users/USER/Documents/Ben/SaaS/social_media_schedule.csv).
3. The columns are:
   - `Day`
   - `Date_To_Post`
   - `Platform`
   - `Post_Type`
   - `Headline_Graphic_Text`
   - `Caption`
   - `Image_URL` (Direct link to the flyer or video hosted on your R2 bucket or Google Drive)
   - `Status` (Change from `Scheduled` to `Ready` when you want it to trigger, or leave as `Scheduled` if using a scheduled date filter)

### Step B: Create the Zap in Zapier
1. Log in to [Zapier](https://zapier.com) and click **Create Zap**.
2. **Trigger**:
   - App: **Google Sheets**
   - Event: **New or Updated Spreadsheet Row**
   - Spreadsheet: Select `ShopLink Social Media Schedule`
   - Worksheet: `Sheet1`
   - Trigger Column: `Status` (so it fires whenever `Status` becomes `Ready` or `Publish`)
3. **Action 1 (Filter by Zapier)**:
   - Only continue if `Status` exactly matches `Ready`.
4. **Action 2 (Publish to Instagram Business)**:
   - App: **Instagram for Business**
   - Event: **Publish Photo** (or **Publish Reel** for video days)
   - Photo / Media URL: Map to the `Image_URL` field from Google Sheets.
   - Caption: Map to the `Caption` field from Google Sheets.
5. **Action 3 (Publish to Facebook Page)**:
   - App: **Facebook Pages**
   - Event: **Create Page Photo**
   - Photo: Map to `Image_URL`
   - Description: Map to `Caption`
6. **Action 4 (Update Row in Google Sheets)**:
   - App: **Google Sheets**
   - Event: **Update Spreadsheet Row**
   - Row: Map to the Trigger Row ID
   - Change `Status` to `Posted` so it never posts twice.

---

## 3. Alternative: Scheduled Daily Digest via Zapier Schedule

If you want Zapier to run **every morning at 8:30 AM** automatically:
1. **Trigger**: **Schedule by Zapier** (Every Day at 08:30 AM).
2. **Action**: **Google Sheets -> Lookup Spreadsheet Row** where `Date_To_Post` starts with today's date and `Status` is `Scheduled`.
3. **Action**: Post to Instagram / Facebook.
4. **Action**: Update row status to `Posted`.

---

## 4. What About WhatsApp Status?

> [!NOTE]
> Meta restricts third-party bots and Zapier from directly posting to personal WhatsApp Status stories to prevent spam. 
> 
> **Best Practice for WhatsApp Status Automation:**
> Add a Zapier step that sends a **WhatsApp message directly to your own phone** (or a Telegram alert) at 8:00 AM with the day's image and ready-to-copy caption. You simply tap "Forward to My Status" in 5 seconds without typing or searching.
