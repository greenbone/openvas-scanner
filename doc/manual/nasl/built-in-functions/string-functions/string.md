# string(3nasl)

## NAME

**string** - concatenate given values

## SYNOPSIS

*string* **string**(*any*...);

**string** takes any number of arguments

## DESCRIPTION

This function takes any argument of any type, converts them into strings and concatenates them. The conversion of the arguments have these rules:

- *int*: the decimal number is just converted into a string
- *string*: is just taken as it is
- *array*: is converted in its readable form
- *NULL*: is not converted into anything
- *bool*: *TRUE* is converted into "1" and *FALSE* into "0"
- undefined variables are just ignored

This function works similar to **[raw_string(3nasl)](raw_string.md)** and is the same as **[strcat(3nasl)](strcat.md)**.

## RETURN VALUE

All given arguments are converted to *string* and concatenated in their given order.

## SEE ALSO

**[raw_string(3nasl)](raw_string.md)**, **[strcat(3nasl)](strcat.md)**
